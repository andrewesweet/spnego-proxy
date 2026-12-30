package proxy

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// Request.Write closes its input even on a failed write. The net/http body
// would drain unread content then, possibly waiting forever for a client.
// EOF includes the last chunk and trailers.
type uploadBody struct {
	io.Reader
	done bool
}

func (b *uploadBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.done = errors.Is(err, io.EOF)
	return n, err
}
func (*uploadBody) Close() error { return nil }

func consumed(req *http.Request) bool {
	if b, ok := req.Body.(*uploadBody); ok {
		return b.done
	}
	return req.Body == nil || req.Body == http.NoBody
}

var errUploadStopped = errors.New("the upload was stopped")

// upload is a request body that travels to the server while the session waits
// for the answer (HTTP-18).
type upload struct {
	client net.Conn
	reader *headReader
	server *responseConn
	expect bool

	sent    chan error
	ended   bool
	err     error
	surplus bool

	besideAnswer guarded[bool]
}

func startUpload(client net.Conn, reader *headReader, server *responseConn, expect bool, send func() error) *upload {
	u := &upload{client: client, reader: reader, server: server, expect: expect, sent: make(chan error, 1)}
	server.startUpload(reader, expect)
	go func() {
		err := send()
		server.uploadDone()
		if err != nil && !socketAborted(server.Conn, true) {
			u.failed()
		}
		u.sent <- err
	}()
	return u
}

func (u *upload) failed() {
	beside := u.besideAnswer.lock()
	defer u.besideAnswer.unlock()
	if *beside {
		_ = closeWrite(u.server.Conn)
		return
	}
	u.server.abortRead()
}

func (u *upload) goOn() bool {
	beside := u.besideAnswer.lock()
	defer u.besideAnswer.unlock()
	*beside = !u.server.reads.stopped()
	return *beside
}

func (u *upload) wait() {
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		n, err := io.Copy(io.Discard, u.server)
		if n > 0 {
			u.surplus = true
		}
		if u.server.reads.stopped() {
			return
		}
		limit := time.Now()
		if err == nil {
			limit = limit.Add(lingerTimeout)
		}
		_ = u.client.SetReadDeadline(limit)
		_ = u.server.SetWriteDeadline(limit)
	}()
	err := <-u.sent
	u.server.abortRead()
	<-watched
	u.server.resumeRead()
	_ = u.client.SetReadDeadline(time.Time{})
	_ = u.server.SetWriteDeadline(time.Time{})
	u.end(err)
}

func (u *upload) continued() {
	if u != nil {
		u.server.bodyExpected.Store(true)
	}
}

func (u *upload) finished() bool {
	if !u.ended {
		select {
		case err := <-u.sent:
			u.end(err)
		default:
		}
	}
	return u.ended
}

func (u *upload) end(err error) {
	u.ended, u.err = true, err
	u.reader.src.received = nil
}

func (u *upload) stop() error {
	if !u.finished() {
		tc, overTLS := u.server.Conn.(*upstreamTLSConn)
		if overTLS {
			tc.transport.keepRecords()
		}
		_ = u.client.SetReadDeadline(time.Now())
		_ = u.server.SetWriteDeadline(time.Now())
		u.end(<-u.sent)
		if overTLS && u.err == nil {
			if tc.transport.kept.any() {
				u.err = errUploadStopped
			} else {
				tc.transport.keeps.Store(false)
			}
		}
		_ = u.client.SetReadDeadline(time.Time{})
		_ = u.server.SetWriteDeadline(time.Time{})
	}
	if u.err != nil {
		u.server.resumeRead()
	}
	return u.err
}

// abandon closes the server connection at once. TLS would first try to send an
// alert behind a body that the server does not read.
func (u *upload) abandon() { _ = transportOf(u.server.Conn).Close() }

// endRequest tells the server that the rest of a stopped upload will not come.
// Many servers drop the rest of their answer at the end of the request, so wait
// for a pause in the answer; the reading goes on meanwhile for a roomless TLS
// alert.
func (u *upload) endRequest() {
	conn := u.server.Conn
	go func() {
		err := closeWrite(conn)
		if tc, ok := conn.(*upstreamTLSConn); ok && err == nil {
			err = tc.transport.sendKept()
		}
		if err != nil {
			_ = closeWrite(transportOf(conn))
		}
	}()
}

func refusedAnswer(err error) bool {
	return errors.Is(err, errUpstreamRejectedAuth) || errors.Is(err, errContentLengthInvalid) ||
		errors.Is(err, errMalformedResponse) || errors.Is(err, errResponseHeadTooLarge) || errors.Is(err, errSwitchedProtocols)
}

func (u *upload) settle(resp *http.Response, readErr error) error {
	if u == nil {
		return nil
	}
	early := !u.finished()
	if early && resp != nil && resp.StatusCode < http.StatusBadRequest &&
		(!u.expect || u.server.bodyBegun.Load()) && u.goOn() {
		return nil
	}
	failed := !early || u.server.reads.stopped()
	err := u.stop()
	if resp != nil {
		if err != nil && !delimitedByClose(resp) {
			u.server.onPause = u.endRequest
		}
		// Never reuse an incomplete request stream. A server that refused an
		// expectation (RFC 9110 §10.1.1) may not know that the body came after
		// all, and would take it for the next request.
		if err != nil || early && u.expect {
			resp.Close = true
		}
		return nil
	}
	if err != nil {
		u.abandon()
	}
	if failed && !refusedAnswer(readErr) {
		return err
	}
	return nil
}

func (s *ClientSession) finishUpload(u *upload, req *http.Request, resp *http.Response, relayErr error) bool {
	if u == nil {
		return true
	}
	if relayErr == nil && !u.finished() {
		if connectionWillClose(req, resp) {
			_ = closeWrite(s.conn)
		}
		u.wait()
	}
	err := u.stop()
	if err == nil {
		if u.surplus {
			u.abandon()
		}
		return true
	}
	u.abandon()
	if relayErr == nil && (!u.expect || u.server.bodyBegun.Load()) {
		slog.Warn("request body not sent in full, the server answered first", "status", resp.StatusCode, "error", err, "client_addr", s.clientAddr, "server_addr", u.server.RemoteAddr(), "method", req.Method, "host", req.Host)
	}
	return false
}

func expectsContinue(req *http.Request) bool {
	for _, value := range req.Header.Values("Expect") {
		for token := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "100-continue") {
				return true
			}
		}
	}
	return false
}

func exchangeRequest(client net.Conn, clientReader *headReader, server *responseConn, req *http.Request, writeRequest func() error, readOne func() (*http.Response, error)) (resp *http.Response, u *upload, requestWriteErr, clientWriteErr, err error) {
	if !consumed(req) {
		req.Body = &uploadBody{Reader: req.Body}
	}
	expect := expectsContinue(req)
	inHand := req.ContentLength > 0 && req.ContentLength <= int64(clientReader.Buffered())
	if req.Body == nil || req.Body == http.NoBody || inHand && !expect {
		if requestWriteErr = writeRequest(); requestWriteErr != nil {
			return
		}
	} else {
		u = startUpload(client, clientReader, server, expect, writeRequest)
	}
	resp, clientWriteErr, err = readThroughInterim(client, req, readOne, u.continued)
	requestWriteErr = u.settle(resp, err)
	return
}
