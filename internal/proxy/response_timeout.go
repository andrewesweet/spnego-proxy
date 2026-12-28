package proxy

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"
)

// errResponseTimeout is returned by every read after no byte of a response
// arrived for the whole -response-timeout. It is not a net.Error, so it is not
// taken for a tunnel's idle timeout or an ordinary close.
var errResponseTimeout = errors.New("timed out waiting for the response")

// answerPause is how long an answer may pause before a stopped request ends. A
// server may wait for that end, but many drop the rest of their answer when they
// see it. Half of a shorter -response-timeout leaves the server time to go on.
const answerPause = 5 * time.Second

// responseConn is a connection to the upstream proxy or to a direct target. It
// limits how long a read waits for the next bytes of a response. The limit
// covers only the time spent in Read, so an idle connection, a slow client and
// a request that is still being written before the first read do not count.
//
// The proxy may read the response while the request body is still on its way.
// Then it waits for the client and not for the server, so the limit starts
// again when the request has been sent. With Expect: 100-continue this holds
// from the first byte of the body or a 100 (Continue).
type responseConn struct {
	net.Conn
	timeout time.Duration // 0 or less means no limit
	expired bool          // used by the reading goroutine only
	asked   time.Time     // when sendIfSilent began to wait; also only for that goroutine

	// beforeWait, if not nil, runs before each read of the socket. Like
	// expired, it belongs to the reading goroutine.
	beforeWait func() error

	// onPause, if not nil, runs once when a read has waited for the pause of
	// answerPause. It also belongs to the reading goroutine.
	onPause func()

	bodyExpected atomic.Bool               // the client may send the body
	bodyBegun    atomic.Bool               // the first bytes of the body have arrived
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
	if c.beforeWait != nil {
		if err := c.beforeWait(); err != nil {
			return 0, err
		}
	}
	if c.timeout <= 0 && c.onPause == nil {
		return c.Conn.Read(b)
	}
	start := time.Now()
	if !c.asked.IsZero() {
		start, c.asked = c.asked, time.Time{} // sendIfSilent has waited since then
	}
	for {
		var deadline time.Time
		since := c.waitingSince(start)
		if c.timeout > 0 {
			deadline = since.Add(c.timeout)
			if !time.Now().Before(deadline) {
				c.expired = true
				return 0, errResponseTimeout
			}
		}
		if c.onPause != nil {
			pause := since.Add(c.pause())
			if time.Now().Before(pause) {
				deadline = pause
			} else {
				c.onPause()
				c.onPause = nil
			}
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

func (c *responseConn) pause() time.Duration {
	if c.timeout > 0 {
		return min(answerPause, c.timeout/2)
	}
	return answerPause
}

// sendIfSilent is directConn.sendIfSilent under the limit for a read. The first
// Read after it finds the answer or meets the limit again. If the server took the
// request slowly, that Read begins the wait.
func (c *responseConn) sendIfSilent(p []byte) (sent bool, err error) {
	if c.timeout > 0 {
		c.asked = time.Now()
		_ = c.SetReadDeadline(c.asked.Add(c.timeout))
	}
	sent, waited, err := c.Conn.(*directConn).sendIfSilent(p)
	if !waited {
		c.asked = time.Time{}
	}
	return sent, err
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
	if c.bodyExpected.Load() || c.bodyBegun.Load() {
		return time.Now()
	}
	return start
}

// startUpload prepares for a response that is read while a request body is
// copied from client. If the client waits for permission, it watches the bytes
// that arrive and not the body that net/http decodes from them, because a
// decoder may wait in the middle of a chunk without returning anything.
func (c *responseConn) startUpload(client *headReader, expect bool) {
	c.sentAt.Store(nil)
	c.bodyExpected.Store(!expect)
	c.bodyBegun.Store(client.Buffered() > 0)
	if expect {
		client.src.received = &c.bodyBegun
	}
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
