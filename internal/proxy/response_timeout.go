package proxy

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

// errResponseTimeout is returned by every read after no byte of a response
// arrived for the whole -response-timeout. It is not a net.Error, so it is not
// taken for a tunnel's idle timeout or an ordinary close.
var errResponseTimeout = errors.New("timed out waiting for the response")

// responseConn is a connection to the upstream proxy or to a direct target. It
// limits how long a read waits for the next bytes of a response. The limit
// covers only the time spent in Read, so an idle connection, a slow client and
// a request that is still being written before the first read do not count.
//
// With Expect: 100-continue the proxy reads the response while the request
// body is still on its way. From the first body byte, or a 100 (Continue), the
// proxy waits for the client and not for the server, so the limit starts again
// when the request has been sent.
type responseConn struct {
	net.Conn
	timeout time.Duration // 0 or less means no limit
	expired bool          // used by the reading goroutine only

	bodyExpected atomic.Bool               // the client may send, or is sending, the body
	sentAt       atomic.Pointer[time.Time] // when the request had been sent; nil before that
	aborted      atomic.Bool               // abortRead was called
}

func newResponseConn(conn net.Conn, timeout time.Duration) *responseConn {
	return &responseConn{Conn: conn, timeout: timeout}
}

func (c *responseConn) Read(b []byte) (int, error) {
	if c.expired {
		return 0, errResponseTimeout
	}
	if c.timeout <= 0 {
		return c.Conn.Read(b)
	}
	start := time.Now()
	for {
		deadline := c.waitingSince(start).Add(c.timeout)
		if !time.Now().Before(deadline) {
			c.expired = true
			return 0, errResponseTimeout
		}
		_ = c.SetReadDeadline(deadline)
		// Checked after arming the deadline: abortRead sets the flag first, so
		// either this sees the flag or the abort's deadline is the later one.
		if c.aborted.Load() {
			return 0, os.ErrDeadlineExceeded
		}
		n, err := c.Conn.Read(b)
		if n > 0 || err == nil || !isTimeoutError(err) || c.aborted.Load() {
			return n, err
		}
	}
}

// ReadFrom lets a request body reach the server as it arrives. net/http holds
// it back in a 4 KB buffer when the connection has no ReadFrom.
func (c *responseConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(c.Conn, r)
}

// waitingSince returns when the wait for the server started, for a read that
// began at start.
func (c *responseConn) waitingSince(start time.Time) time.Time {
	if sent := c.sentAt.Load(); sent != nil {
		if sent.After(start) {
			return *sent
		}
		return start
	}
	if c.bodyExpected.Load() {
		return time.Now()
	}
	return start
}

// startUpload prepares for a response that is read while req is written, and
// watches req's body for its first byte.
func (c *responseConn) startUpload(req *http.Request) {
	c.sentAt.Store(nil)
	c.bodyExpected.Store(false)
	req.Body = &uploadBody{ReadCloser: req.Body, conn: c}
}

// uploadDone records that the request has been sent.
func (c *responseConn) uploadDone() {
	now := time.Now()
	c.sentAt.Store(&now)
}

// abortRead wakes a blocked Read and makes further reads fail until resumeRead.
func (c *responseConn) abortRead() {
	c.aborted.Store(true)
	_ = c.SetReadDeadline(time.Now())
}

func (c *responseConn) resumeRead() {
	c.aborted.Store(false)
	_ = c.SetReadDeadline(time.Time{})
}

// uploadBody is a request body that reports its first byte to conn.
type uploadBody struct {
	io.ReadCloser
	conn *responseConn
}

func (u *uploadBody) Read(b []byte) (int, error) {
	n, err := u.ReadCloser.Read(b)
	if n > 0 {
		u.conn.bodyExpected.Store(true)
	}
	return n, err
}
