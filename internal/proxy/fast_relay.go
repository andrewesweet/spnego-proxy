package proxy

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"sync"
)

const relayBufferSize = 16 << 10

var relayBufferPool = sync.Pool{New: func() any {
	b := make([]byte, 0, relayBufferSize)
	return &b
}}

type fastRequest struct {
	out       *[]byte
	bodyLen   int64
	isConnect bool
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
	isConnect := bytes.HasPrefix(head, []byte(http.MethodConnect+" "))
	if len(head) == 0 || s.proxyConn == nil && !isConnect {
		return false
	}
	buf := relayBufferPool.Get().(*[]byte)
	out, host, bodyLen, ok := appendFastRequest((*buf)[:0], head, s.cfg.Pseudonym)
	if ok && s.cfg.NoProxy != nil {
		matched, _ := s.cfg.NoProxy.Match(string(host))
		ok = !matched
	}
	if ok && isConnect {
		_, port, _ := bytes.Cut(host, []byte(":"))
		ok = connectPortAllowed(string(port), s.cfg.ConnectPorts)
	} else if ok {
		s.dropUnlessReusable()
		ok = s.proxyConn != nil
	}
	if !ok {
		relayBufferPool.Put(buf)
		return false
	}
	*buf = out
	_, _ = s.reqReader.Discard(len(head))
	fr.out, fr.bodyLen, fr.isConnect = buf, bodyLen, isConnect
	return true
}

func (s *ClientSession) relayFast(fr fastRequest) bool {
	defer relayBufferPool.Put(fr.out)
	headLen := len(*fr.out)
	rest, err := s.sendFastRequest(fr)
	if err != nil {
		req := parseSentHead((*fr.out)[:headLen])
		if rest == 0 {
			req.Body = http.NoBody
		}
		s.rejectUnsent(req, err)
		return false
	}
	var up *upload
	var body *uploadBody
	if rest > 0 {
		body = new(uploadBody)
		up = startUpload(s.conn, s.reqReader, s.proxyConn, false, func() error {
			unread, err := s.sendFastBody(rest)
			body.done = unread == 0
			return err
		})
	}

	r := s.proxyConn.reader
	head := r.peekHead()
	isHEAD := bytes.HasPrefix(*fr.out, []byte(http.MethodHead+" "))
	if up != nil && up.finished() && up.err == nil {
		up = nil
	}
	if len(head) > 0 && !isHEAD && up == nil {
		reply := relayBufferPool.Get().(*[]byte)
		defer relayBufferPool.Put(reply)
		if rewritten, bodyLen, ok := appendFastResponse((*reply)[:0], head, s.cfg.Pseudonym); ok {
			_, _ = r.Discard(len(head))
			return s.sendFastResponse(rewritten, bodyLen, fr.bodyLen == 0)
		}
	}
	req := parseSentHead((*fr.out)[:headLen])
	req.Body = http.NoBody
	if up != nil {
		req.Body = body
	} else if fr.bodyLen > 0 {
		req.Body = &uploadBody{done: true}
	}
	return s.relayReply(req, up)
}

func (r *headReader) peekHead() []byte {
	if _, err := r.Peek(1); err != nil {
		// A socket reports a reset only once, so keep the error for the general path.
		r.src.err = err
		return nil
	}
	buffered, _ := r.Peek(r.Reader.Buffered())
	return buffered[:headEnd(buffered)]
}

func (s *ClientSession) openFastTunnel(fr fastRequest) {
	defer relayBufferPool.Put(fr.out)
	s.connect(parseSentHead(*fr.out), false, fr.out)
}

func (s *ClientSession) sendFastRequest(fr fastRequest) (int64, error) {
	out := *fr.out
	part, _ := s.reqReader.Peek(int(min(fr.bodyLen, int64(s.reqReader.Reader.Buffered()))))
	out = append(out, part...)
	_, _ = s.reqReader.Discard(len(part))
	*fr.out = out
	_, err := s.proxyConn.Write(out)
	return fr.bodyLen - int64(len(part)), err
}

func (s *ClientSession) sendFastBody(rest int64) (int64, error) {
	rest, err := spliceBody(s.proxyConn.Conn, s.conn, rest, 0, nil)
	if err != nil {
		return rest, err
	}
	return copyExactly(s.proxyConn.Conn, s.reqReader, rest)
}

func (s *ClientSession) sendFastResponse(out []byte, bodyLen int64, bodiless bool) bool {
	closing := s.ctx.Err() != nil
	if closing {
		out = append(out, headerConnection+": "+connectionClose+crlf...)
	}
	out = append(out, crlf...)
	part, _ := s.proxyConn.reader.Peek(int(min(bodyLen, int64(s.proxyConn.reader.Reader.Buffered()))))
	out = append(out, part...)
	_, _ = s.proxyConn.reader.Discard(len(part))
	_, err := s.conn.Write(out)
	rest := bodyLen - int64(len(part))
	var room *sendRoom
	if bodiless {
		room = newSendRoom(s.conn, rest, s.proxyConn)
		defer room.limit(false)
	}
	if err == nil {
		rest, err = spliceBody(s.conn, s.proxyConn.Conn, rest, s.cfg.ResponseTimeout, room)
	}
	if err == nil {
		_, err = copyExactly(boundWrites(s.conn, room), s.proxyConn.reader, rest)
	}
	if err != nil {
		logForwardError(err, s.proxyConn.RemoteAddr(), s.conn.RemoteAddr())
		return false
	}
	return !closing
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
