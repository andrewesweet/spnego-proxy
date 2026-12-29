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

// relayBufferSize is the space for one message head and the start of its body.
// A head that has not arrived in full or that does not fit a headReader's buffer
// goes to the general path.
const relayBufferSize = 16 << 10

var relayBufferPool = sync.Pool{New: func() any {
	b := make([]byte, 0, relayBufferSize)
	return &b
}}

// fastRequest is a request that relayFast can forward. out holds the rewritten
// head.
type fastRequest struct {
	out       *[]byte
	headLen   int // of the head that still waits in the client's reader
	bodyLen   int64
	isConnect bool
}

// release gives up the request and its buffer.
func (fr *fastRequest) release() {
	if fr.out != nil {
		relayBufferPool.Put(fr.out)
	}
	*fr = fastRequest{}
}

// fastPathAllowed reports whether the settings of this session leave a plain
// request to be forwarded as appendFastRequest rewrites it. Debug logging uses
// the general path, which logs each step.
func fastPathAllowed(cfg *Config) bool {
	return !cfg.Forwarding.ForwardedEnabled && !cfg.Forwarding.XForwardedForEnabled &&
		!debugLogging()
}

func debugLogging() bool { return slog.Default().Enabled(context.Background(), slog.LevelDebug) }

// takeFastRequest takes the next request from the client's reader if it is
// plain, has arrived in full up to its body, and either can go out on the
// upstream connection that is already open or is a CONNECT, which needs a new
// one. Otherwise it takes nothing. The reader keeps a request that is not a
// CONNECT until sendFastRequest.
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

// rewriteRequest stores the request with the given head in fr if it is plain and
// the settings send it to the upstream proxy.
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

// sendsIfSilent reports whether sendFastRequest can look at the upstream
// connection in the same step in which it sends the request. For that the
// request has to be complete.
func (s *ClientSession) sendsIfSilent(headLen int, bodyLen int64) bool {
	_, direct := s.proxyConn.Conn.(*directConn)
	return direct && s.upstreamReader.Buffered() == 0 && int64(headLen)+bodyLen <= int64(s.reqReader.Reader.Buffered())
}

// relayFast forwards a request from takeFastRequest and relays the response. It
// reports whether the client connection may carry a further request.
func (s *ClientSession) relayFast(fr fastRequest) bool {
	defer relayBufferPool.Put(fr.out)
	headLen := len(*fr.out)
	rest, sent, err := s.sendFastRequest(fr)
	if !sent {
		s.dropProxyConn(err)
		return true // the reader still has the request, and it needs a new connection
	}
	if err != nil {
		req := parseSentRequest((*fr.out)[:headLen])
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

	return s.relayFastReply((*fr.out)[:headLen], up, body)
}

// relayFastReply relays the response to the request with the given rewritten
// head. up is nil if all of the request has been sent.
func (s *ClientSession) relayFastReply(sent []byte, up *upload, body *uploadBody) bool {
	head := s.upstreamReader.peekHead()
	// Only the general path relays an answer that beat the upload.
	if up != nil && up.finished() && up.err == nil {
		up = nil
	}
	if !isHeadRequest(sent) && up == nil {
		if more, relayed := s.relayPlainReply(head); relayed {
			return more
		}
	}
	req := parseSentRequest(sent)
	req.Body = http.NoBody
	if up != nil {
		req.Body = body
	}
	return s.relayReply(req, up)
}

// relayPlainReply relays the response with the given head, from peekHead, if it is
// plain. Otherwise it takes nothing and relayed is false. more reports whether the
// client connection may carry a further request.
func (s *ClientSession) relayPlainReply(head []byte) (more, relayed bool) {
	if len(head) == 0 {
		return false, false
	}
	reply := relayBufferPool.Get().(*[]byte)
	defer relayBufferPool.Put(reply)
	rewritten, bodyLen, ok := appendFastResponse((*reply)[:0], head, s.cfg.Pseudonym)
	if !ok {
		return false, false
	}
	_, _ = s.upstreamReader.Discard(len(head))
	return s.sendFastResponse(rewritten, bodyLen), true
}

func isHeadRequest(head []byte) bool { return bytes.HasPrefix(head, []byte(http.MethodHead+" ")) }

// peekHead waits for the next message and returns its head without taking it. It
// returns nothing if the head did not arrive in one piece. It must not wait for
// the rest: only the general path knows a head that ends with bare LF or that is
// already wrong.
func (r *headReader) peekHead() []byte {
	if _, err := r.Peek(1); err != nil {
		if !isTimeoutError(err) { // the end of an upload may cut the wait short
			r.src.failed = err // the general path meets it again
		}
		return nil
	}
	buffered, _ := r.Peek(r.Reader.Buffered())
	return buffered[:headEnd(buffered)]
}

// Reuse the rewritten head for either transmission. Both paths use one
// setup clock and the same decision on whether a challenge permits retry.
func (s *ClientSession) openFastTunnel(fr fastRequest) {
	defer relayBufferPool.Put(fr.out)
	s.connect(connectRequest(*fr.out), false, fr.out, nil)
}

// connectRequest returns the request of a rewritten CONNECT head, as far as
// answers and log lines need it.
func connectRequest(head []byte) *http.Request {
	host := connectTarget(head)
	return &http.Request{
		Method: http.MethodConnect, URL: &url.URL{Host: host}, Host: host, RequestURI: host,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: http.NoBody,
	}
}

// connectTarget returns the target of a rewritten CONNECT head.
func connectTarget(head []byte) string {
	_, rest, _ := bytes.Cut(head, []byte(" "))
	target, _, _ := bytes.Cut(rest, []byte(" "))
	return string(target)
}

// sendFastRequest writes the head and what has arrived of the body to the
// upstream proxy. It returns the length of the rest. If sent is false, the
// connection cannot be used again and nothing has happened.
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

// sendFastBody copies the last rest bytes of the body to the upstream proxy. It
// returns how many of them it did not take from the client.
func (s *ClientSession) sendFastBody(rest int64) (int64, error) {
	rest, err := spliceBody(s.proxyConn.Conn, s.conn, rest, 0)
	if err != nil {
		return rest, err
	}
	return copyExactly(s.proxyConn.Conn, s.reqReader, rest)
}

// sendFastResponse writes the response whose rewritten head, without the empty
// line, is in out. It reports whether the client connection may carry a further
// request.
func (s *ClientSession) sendFastResponse(out []byte, bodyLen int64) bool {
	closing := s.ctx.Err() != nil // as in writeResponse
	if closing {
		out = append(out, headerConnection+": "+connectionClose+crlf...)
	}
	out = append(out, crlf...)
	part, _ := s.upstreamReader.Peek(int(min(bodyLen, int64(s.upstreamReader.Reader.Buffered()))))
	out = append(out, part...)
	_, _ = s.upstreamReader.Discard(len(part))
	return s.finishFastResponse(out, bodyLen-int64(len(part))) && !closing
}

// finishFastResponse writes out to the client and then the last rest bytes of the
// body, which the upstream proxy still has to send or an event loop has read.
func (s *ClientSession) finishFastResponse(out []byte, rest int64) bool {
	_, err := s.conn.Write(out)
	if read := min(rest, int64(len(s.upstreamReader.src.pushed))); err == nil && read > 0 {
		_, err = copyExactly(s.conn, s.upstreamReader, read)
		rest -= read
	}
	if err == nil {
		rest, err = spliceBody(s.conn, s.proxyConn.Conn, rest, s.cfg.ResponseTimeout)
	}
	if err == nil {
		_, err = copyExactly(s.conn, s.upstreamReader, rest)
	}
	if err != nil {
		logForwardError(err, s.proxyConn.RemoteAddr(), s.conn.RemoteAddr())
		return false
	}
	return true
}

// copyExactly copies n bytes. A shorter source is an error.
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

// parseSentRequest returns the request whose rewritten head is given, for the
// general path to finish or to report. It overwrites the path in head.
func parseSentRequest(head []byte) *http.Request {
	method, rest, _ := bytes.Cut(head, []byte(" "))
	if string(method) != http.MethodConnect {
		// The target may hold octets that net/http refuses. Nobody needs it here.
		target, _, _ := bytes.Cut(rest, []byte(" "))
		head = hideTargetPath(head, string(method), string(target))
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		return &http.Request{Method: string(method), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}}
	}
	return req
}
