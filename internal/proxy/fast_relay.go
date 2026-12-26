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
	out     *[]byte
	bodyLen int64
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
// plain, has arrived in full up to its body, and can go out on the upstream
// connection that is already open. Otherwise it takes nothing.
func (s *ClientSession) takeFastRequest(fr *fastRequest) bool {
	if !s.fast || s.proxyConn == nil || len(s.reqReader.src.pushed) > 0 {
		return false
	}
	buffered, _ := s.reqReader.Peek(s.reqReader.Reader.Buffered())
	head := buffered[:headEnd(buffered)]
	if len(head) == 0 {
		return false
	}
	buf := relayBufferPool.Get().(*[]byte)
	out, host, bodyLen, ok := appendFastRequest((*buf)[:0], head, s.cfg.Pseudonym)
	if ok && s.cfg.NoProxy != nil {
		matched, _ := s.cfg.NoProxy.Match(string(host))
		ok = !matched
	}
	if !ok || checkReusable(s.proxyConn.Conn, s.upstreamReader) != nil {
		relayBufferPool.Put(buf)
		return false
	}
	*buf = out
	_, _ = s.reqReader.Discard(len(head))
	fr.out, fr.bodyLen = buf, bodyLen
	return true
}

// relayFast forwards a request from takeFastRequest and relays the response. It
// reports whether the client connection may carry a further request.
func (s *ClientSession) relayFast(fr fastRequest) bool {
	defer relayBufferPool.Put(fr.out)
	headLen := len(*fr.out)
	if err := s.sendFastRequest(fr); err != nil {
		req := parseSentRequest((*fr.out)[:headLen])
		slog.Error("failed to write request to proxy", "error", err, "error_type", errConnectionTerminated.errorType, "client_addr", s.clientAddr, "upstream_addr", s.cfg.Upstream, "method", req.Method, "host", req.Host)
		writeHTTPError(s.conn, req, errConnectionTerminated)
		return false
	}

	r := s.upstreamReader
	var head []byte
	for {
		buffered, _ := r.Peek(r.Reader.Buffered())
		if head = buffered[:headEnd(buffered)]; len(head) > 0 {
			break
		}
		if _, err := r.Peek(len(buffered) + 1); err != nil {
			break // the general path meets it again
		}
	}
	isHEAD := bytes.HasPrefix(*fr.out, []byte(http.MethodHead+" "))
	if len(head) > 0 && !isHEAD {
		reply := relayBufferPool.Get().(*[]byte)
		defer relayBufferPool.Put(reply)
		if rewritten, bodyLen, ok := appendFastResponse((*reply)[:0], head, s.cfg.Pseudonym); ok {
			_, _ = r.Discard(len(head))
			return s.sendFastResponse(rewritten, bodyLen)
		}
	}
	return s.relayReply(parseSentRequest((*fr.out)[:headLen]))
}

// sendFastRequest writes the head and the body to the upstream proxy.
func (s *ClientSession) sendFastRequest(fr fastRequest) error {
	out := *fr.out
	part, _ := s.reqReader.Peek(int(min(fr.bodyLen, int64(s.reqReader.Reader.Buffered()))))
	out = append(out, part...)
	_, _ = s.reqReader.Discard(len(part))
	*fr.out = out
	if _, err := s.proxyConn.Conn.Write(out); err != nil {
		return err
	}
	rest, err := spliceBody(s.proxyConn.Conn, s.conn, fr.bodyLen-int64(len(part)), 0)
	if err != nil {
		return err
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
	_, err := s.conn.Write(out)
	rest := bodyLen - int64(len(part))
	if err == nil {
		rest, err = spliceBody(s.conn, s.proxyConn.Conn, rest, s.cfg.ResponseTimeout)
	}
	if err == nil {
		err = copyExactly(s.conn, s.upstreamReader, rest)
	}
	if err != nil {
		logForwardError(err, s.proxyConn.RemoteAddr(), s.conn.RemoteAddr())
		return false
	}
	return !closing
}

// copyExactly copies n bytes. A shorter source is an error.
func copyExactly(dst io.Writer, src io.Reader, n int64) error {
	if n <= 0 {
		return nil
	}
	buf := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(buf)
	for n > 0 {
		k, err := src.Read((*buf)[:min(n, int64(len(*buf)))])
		if k > 0 {
			n -= int64(k)
			if _, werr := dst.Write((*buf)[:k]); werr != nil {
				return werr
			}
		}
		if err != nil && n > 0 {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// parseSentRequest returns the request whose rewritten head is given, for the
// general path to finish or to report.
func parseSentRequest(head []byte) *http.Request {
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		method, _, _ := bytes.Cut(head, []byte(" "))
		return &http.Request{Method: string(method), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}}
	}
	return req
}
