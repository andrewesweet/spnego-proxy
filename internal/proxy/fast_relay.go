package proxy

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
)

const relayBufferSize = 16 << 10

var relayBufferPool = sync.Pool{New: func() any {
	b := make([]byte, 0, relayBufferSize)
	return &b
}}

type fastRequest struct {
	out       *[]byte
	headLen   int
	bodyLen   int64
	isConnect bool
}

// Whatever still has to go out counts as a body, even the end of the head.
func (fr *fastRequest) body(sent bool) *uploadBody {
	if fr.bodyLen == 0 && sent {
		return nil
	}
	return &uploadBody{done: sent}
}

func (fr *fastRequest) release() {
	if fr.out != nil {
		relayBufferPool.Put(fr.out)
	}
	*fr = fastRequest{}
}

func fastPathAllowed(cfg *Config) bool {
	return !cfg.Forwarding.ForwardedEnabled && !cfg.Forwarding.XForwardedForEnabled &&
		!debugLogging()
}

func debugLogging() bool { return slog.Default().Enabled(context.Background(), slog.LevelDebug) }

func (s *ClientSession) takeFastRequest(fr *fastRequest) bool {
	if !s.fast || len(s.reqReader.src.pushed) > 0 {
		return false
	}
	buffered, _ := s.reqReader.Peek(s.reqReader.Reader.Buffered())
	head := buffered[:headEnd(buffered)]
	if len(head) == 0 || s.proxyConn == nil && !isConnectHead(head) || !rewriteRequest(&s.cfg, head, fr) {
		return false
	}
	if fr.isConnect {
		_, _ = s.reqReader.Discard(len(head))
		return true
	}
	if !s.sendsIfSilent(len(head), fr.bodyLen) {
		if s.dropUnlessReusable(); s.proxyConn == nil {
			fr.release()
			return false
		}
	}
	return true
}

func isConnectHead(head []byte) bool { return bytes.HasPrefix(head, []byte(http.MethodConnect+" ")) }

func rewriteRequest(cfg *Config, head []byte, fr *fastRequest) bool {
	buf := relayBufferPool.Get().(*[]byte)
	out, host, bodyLen, ok := appendFastRequest((*buf)[:0], head, cfg.Pseudonym)
	if ok && cfg.NoProxy != nil {
		matched, _ := cfg.NoProxy.Match(string(host))
		ok = !matched
	}
	isConnect := isConnectHead(head)
	if ok && isConnect {
		_, port, _ := bytes.Cut(host, []byte(":"))
		ok = connectPortAllowed(string(port), cfg.ConnectPorts)
	}
	if !ok {
		relayBufferPool.Put(buf)
		return false
	}
	*buf = out
	*fr = fastRequest{out: buf, headLen: len(head), bodyLen: bodyLen, isConnect: isConnect}
	return true
}

func (s *ClientSession) sendsIfSilent(headLen int, bodyLen int64) bool {
	_, direct := s.proxyConn.Conn.(*directConn)
	return direct && s.proxyConn.reader.Buffered() == 0 && int64(headLen)+bodyLen <= int64(s.reqReader.Reader.Buffered())
}

func (s *ClientSession) relayFast(fr fastRequest) bool {
	defer relayBufferPool.Put(fr.out)
	headLen := len(*fr.out)
	rest, sent, err := s.sendFastRequest(fr)
	if !sent {
		s.dropProxyConn(err)
		return true
	}
	if err != nil {
		req := parseSentHead((*fr.out)[:headLen])
		if rest == 0 {
			req.Body = http.NoBody
		}
		s.rejectUnsent(req, err)
		return false
	}
	var up *upload
	body := fr.body(rest == 0)
	if rest > 0 {
		up = startUpload(s.conn, s.reqReader, s.proxyConn, false, func() error {
			unread, err := s.sendFastBody(rest)
			body.done = unread == 0
			return err
		})
	}

	return s.relayFastReply((*fr.out)[:headLen], up, body)
}

func (s *ClientSession) relayFastReply(sent []byte, up *upload, body *uploadBody) bool {
	r := s.proxyConn.reader
	head := r.peekHead()
	isHEAD := isHeadRequest(sent)
	if up != nil && up.finished() && up.err == nil {
		up = nil
	}
	if len(head) > 0 && !isHEAD && up == nil {
		reply := relayBufferPool.Get().(*[]byte)
		defer relayBufferPool.Put(reply)
		if rewritten, bodyLen, ok := appendFastResponse((*reply)[:0], head, s.cfg.Pseudonym); ok {
			_, _ = r.Discard(len(head))
			return s.sendFastResponse(rewritten, bodyLen, body != nil)
		}
	}
	req := parseSentHead(sent)
	req.Body = http.NoBody
	if body != nil {
		req.Body = body
	}
	return s.relayReply(req, up)
}

func isHeadRequest(head []byte) bool { return bytes.HasPrefix(head, []byte(http.MethodHead+" ")) }

func (r *headReader) peekHead() []byte {
	if _, err := r.Peek(1); err != nil {
		if !isTimeoutError(err) {
			r.src.failed = err
		}
		return nil
	}
	buffered, _ := r.Peek(r.Reader.Buffered())
	return buffered[:headEnd(buffered)]
}

func (s *ClientSession) openFastTunnel(fr fastRequest) {
	defer relayBufferPool.Put(fr.out)
	s.connect(connectRequest(*fr.out), false, fr.out, nil)
}

func connectRequest(head []byte) *http.Request {
	host := connectTarget(head)
	return &http.Request{
		Method: http.MethodConnect, URL: &url.URL{Host: host}, Host: host, RequestURI: host,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: http.NoBody,
	}
}

func connectTarget(head []byte) string {
	_, rest, _ := bytes.Cut(head, []byte(" "))
	target, _, _ := bytes.Cut(rest, []byte(" "))
	return string(target)
}

func (s *ClientSession) sendFastRequest(fr fastRequest) (rest int64, sent bool, err error) {
	atOnce := s.sendsIfSilent(fr.headLen, fr.bodyLen)
	buffered, _ := s.reqReader.Peek(s.reqReader.Reader.Buffered())
	part := buffered[fr.headLen:]
	part = part[:min(fr.bodyLen, int64(len(part)))]
	out := append(*fr.out, part...)
	if atOnce {
		if sent, err = s.proxyConn.sendIfSilent(out); !sent {
			return 0, false, err
		}
	}
	_, _ = s.reqReader.Discard(fr.headLen + len(part))
	*fr.out = out
	if !atOnce {
		_, err = s.proxyConn.Write(out)
	}
	return fr.bodyLen - int64(len(part)), true, err
}

func (s *ClientSession) sendFastBody(rest int64) (int64, error) {
	rest, err := spliceBody(s.proxyConn.Conn, s.conn, rest, 0, nil)
	if err != nil {
		return rest, err
	}
	return copyExactly(s.proxyConn.Conn, s.reqReader, rest)
}

func (s *ClientSession) sendFastResponse(out []byte, bodyLen int64, afterUpload bool) bool {
	closing := s.ctx.Err() != nil
	if closing {
		out = append(out, headerConnection+": "+connectionClose+crlf...)
	}
	out = append(out, crlf...)
	part, _ := s.proxyConn.reader.Peek(int(min(bodyLen, int64(s.proxyConn.reader.Reader.Buffered()))))
	out = append(out, part...)
	_, _ = s.proxyConn.reader.Discard(len(part))
	return s.finishFastResponse(out, bodyLen-int64(len(part)), afterUpload) && !closing
}

func (s *ClientSession) finishFastResponse(out []byte, rest int64, afterUpload bool) bool {
	_, err := s.conn.Write(out)
	if read := min(rest, int64(len(s.proxyConn.reader.src.pushed))); err == nil && read > 0 {
		_, err = copyExactly(s.conn, s.proxyConn.reader, read)
		rest -= read
	}
	if err == nil && rest > 0 {
		var room *sendRoom
		if !afterUpload {
			room = newSendRoom(s.conn, s.proxyConn)
			defer room.end()
		}
		if rest, err = spliceBody(s.conn, s.proxyConn.Conn, rest, s.cfg.ResponseTimeout, room); err == nil {
			_, err = copyExactly(boundWrites(s.conn, room), s.proxyConn.reader, rest)
		}
	}
	if err != nil {
		logForwardError(err, s.proxyConn.RemoteAddr(), s.conn.RemoteAddr())
		return false
	}
	return true
}

func copyExactly(dst io.Writer, src io.Reader, n int64) (int64, error) {
	if n <= 0 {
		return 0, nil
	}
	buf := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(buf)
	for n > 0 {
		k, err := src.Read((*buf)[:min(n, int64(len(*buf)))])
		if k > 0 {
			n -= int64(k)
			if _, werr := dst.Write((*buf)[:k]); werr != nil {
				return n, werr
			}
		}
		if err != nil && n > 0 {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return n, err
		}
	}
	return 0, nil
}

func parseSentHead(head []byte) *http.Request {
	method, rest, _ := bytes.Cut(head, []byte(" "))
	if string(method) != http.MethodConnect {
		// The target may hold octets that net/http refuses (HTTP-19).
		target, _, _ := bytes.Cut(rest, []byte(" "))
		head = hideTargetPath(bytes.Clone(head), string(method), string(target))
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		return &http.Request{Method: string(method), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}}
	}
	return req
}
