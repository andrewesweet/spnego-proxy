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
}

// startUpload runs send, which copies the body from the client to the server.
func startUpload(client net.Conn, reader *headReader, server *responseConn, expect bool, send func() error) *upload {
	u := &upload{client: client, reader: reader, server: server, expect: expect, sent: make(chan error, 1)}
	server.startUpload(reader, expect)
	go func() {
		err := send()
		server.uploadDone()
		if err != nil && !socketAborted(server.Conn, true) {
			// The server still waits for the body and may never answer, so wake
			// the read. If the server has gone instead, that read ends by itself,
			// after what the server sent before.
			server.abortRead()
		}
		u.sent <- err
	}()
	return u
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
		_ = u.client.SetReadDeadline(time.Now())
		_ = u.server.SetWriteDeadline(time.Now())
		u.end(<-u.sent)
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

// settle decides on the upload when the final response has arrived, or with
// nil when none did. A successful answer leaves it running, because the server
// may read on: finishUpload waits for it. Anything else stops it. settle
// returns an error if the upload failed first and left no response to relay.
func (u *upload) settle(resp *http.Response) error {
	if u == nil {
		return nil
	}
	early := !u.finished()
	if early && resp != nil && resp.StatusCode < http.StatusBadRequest && u.server.bodyExpected.Load() {
		return nil
	}
	failed := !early || u.server.aborted.Load()
	err := u.stop()
	if resp != nil {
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
	if failed {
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
		u.end(<-u.sent)
	}
	err := u.stop()
	if err == nil {
		return true
	}
	u.abandon()
	if relayErr == nil {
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
	requestWriteErr = u.settle(resp)
	return
}
