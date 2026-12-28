package proxy

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Request.Write closes its input even on a failed write. The net/http body
// would drain unread content then, possibly waiting forever for a client.
// Only the session owns that input. EOF includes the last chunk and trailers.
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
// for the answer (HTTP-18). A server may answer and stop reading, so waiting
// for the end of the body first could hide the answer forever. A nil *upload
// stands for a request that went out in full before the first read.
//
// The upload's goroutine owns reads from the client and writes to the server.
// The session owns the other two directions, and both again once ended is set.
type upload struct {
	client net.Conn
	reader *headReader // reads client
	server *responseConn
	expect bool // Expect: 100-continue, so the client may hold back the body

	sent  chan error
	ended bool
	err   error // why the server did not get the whole body, once ended is set

	mu       sync.Mutex
	answered bool // settle has left the upload running beside the answer
	surplus  bool // the server sent more than its answer
}

// startUpload runs send, which copies the body from the client to the server.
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

// failed tells the other side of the exchange that the rest of the body will
// not come. If the server has gone instead, the session's read ends by itself,
// after what the server sent before.
func (u *upload) failed() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.answered {
		// The rest of the answer may still come. The server must not wait for
		// the body before that.
		_ = closeWrite(u.server.Conn)
		return
	}
	// The server still waits for the body and may never answer.
	u.server.abortRead()
}

// goOn leaves the upload running beside the answer. It reports false if the
// upload has already failed.
func (u *upload) goOn() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.answered = !u.server.aborted.Load()
	return u.answered
}

// wait lets the upload run to its end after the answer. The server is silent
// now, but it may close while the client is silent too. A server that has only
// ended its own side may still read, so the upload gets a last period then.
func (u *upload) wait() {
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		n, err := io.Copy(io.Discard, u.server)
		if n > 0 {
			u.surplus = true
		}
		if u.server.aborted.Load() {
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

// continued records that the client may start the body now.
func (u *upload) continued() {
	if u != nil {
		u.server.bodyExpected.Store(true)
	}
}

// finished reports whether the upload has ended, without waiting for it.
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

// stop ends the upload if it still runs, and lets the session read on from the
// server. The client's stream is in an unknown place after an error.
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
			if tc.transport.hasKept() {
				u.err = errUploadStopped // all of the body, but only in our memory
			} else {
				tc.transport.keeps.Store(false) // the server has it all, and may get more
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

// endRequest tells the server that the rest of a stopped upload will not come. It
// may read to the end of the request before it sends the rest of its answer. But
// many servers drop that rest at the end of the request, so this has to wait for a
// pause in the answer. An answer that ends with the connection never gets here: it
// would look complete without the rest. The reading goes on meanwhile, because a
// TLS alert may find no room for seconds.
func (u *upload) endRequest() {
	conn := u.server.Conn
	go func() {
		err := closeWrite(conn)
		if tc, ok := conn.(*upstreamTLSConn); ok && err == nil {
			// The stop may have cut off a TLS record. The server needs its rest
			// before the alert.
			err = tc.transport.sendKept()
		}
		if err != nil {
			_ = closeWrite(transportOf(conn))
		}
	}()
}

// refusedAnswer reports whether err is about the content of a final response,
// and not about a failure to receive one.
func refusedAnswer(err error) bool {
	return errors.Is(err, errUpstreamRejectedAuth) || errors.Is(err, errContentLengthInvalid) ||
		errors.Is(err, errMalformedResponse) || errors.Is(err, errResponseHeadTooLarge) || errors.Is(err, errSwitchedProtocols)
}

// settle decides on the upload when the final response has arrived, or when
// readErr says why there is none to relay. A successful answer leaves the
// upload running, because the server may read on: finishUpload waits for it.
// Anything else stops it, and so does an answer to an expectation before the
// client has begun the body. settle returns an error if the upload failed
// first and that is why there is no response.
func (u *upload) settle(resp *http.Response, readErr error) error {
	if u == nil {
		return nil
	}
	early := !u.finished()
	if early && resp != nil && resp.StatusCode < http.StatusBadRequest &&
		(!u.expect || u.server.bodyBegun.Load()) && u.goOn() {
		return nil
	}
	failed := !early || u.server.aborted.Load()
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
	return nil // report why there is no response, not the stop that followed
}

// finishUpload ends the exchange once resp has been relayed, or could not be.
// It reports whether the server got the whole request.
func (s *ClientSession) finishUpload(u *upload, req *http.Request, resp *http.Response, relayErr error) bool {
	if u == nil {
		return true
	}
	if relayErr == nil && !u.finished() {
		if connectionWillClose(req, resp) {
			// The end of the connection may be what ends the response.
			_ = closeWrite(s.conn)
		}
		u.wait()
	}
	err := u.stop()
	if err == nil {
		if u.surplus {
			u.abandon() // not to be used again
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

// exchangeRequest sends req and reads the final response, relaying interim
// ones. The upload that it returns may still run: finishUpload ends it. A body
// that has arrived in full is written at once. It is no larger than the
// client's read buffer, so it fits the server's empty send queue.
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
