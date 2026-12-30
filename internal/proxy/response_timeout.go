package proxy

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"
)

var errResponseTimeout = errors.New("timed out waiting for the response")

type responseConn struct {
	net.Conn
	reader  *headReader
	timeout time.Duration
	expired bool
	patient func() bool

	beforeWait func() error

	whenSilent func()

	bodyExpected atomic.Bool
	bodyBegun    atomic.Bool
	sentAt       atomic.Pointer[time.Time]
	reads        readStop
}

func newResponseConn(conn net.Conn, timeout time.Duration) *responseConn {
	c := &responseConn{Conn: conn, timeout: timeout}
	c.reader = newHeadReader(c)
	return c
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
	if c.timeout <= 0 && c.whenSilent == nil {
		return c.Conn.Read(b)
	}
	start := time.Now()
	for {
		var deadline time.Time
		if c.timeout > 0 {
			deadline = c.waitingSince(start).Add(c.timeout)
			if !time.Now().Before(deadline) {
				c.expired = true
				return 0, errResponseTimeout
			}
		}
		if c.whenSilent != nil {
			deadline = start.Add(lingerTimeout)
			if c.timeout > 0 {
				deadline = start.Add(min(lingerTimeout, c.timeout/2))
			}
			if !time.Now().Before(deadline) {
				go c.whenSilent()
				c.whenSilent = nil
				continue
			}
		}
		if !c.reads.arm(c.Conn, deadline) {
			return 0, os.ErrDeadlineExceeded
		}
		n, err := c.Conn.Read(b)
		if n > 0 || err == nil || !isTimeoutError(err) || c.reads.stopped() {
			return n, err
		}
	}
}

// ReadFrom lets a request body reach the server as it arrives. net/http holds
// it back in a 4 KB buffer when the connection has no ReadFrom.
func (c *responseConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(c.Conn, r)
}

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

func (c *responseConn) startUpload(client *headReader, expect bool) {
	c.sentAt.Store(nil)
	c.bodyExpected.Store(!expect)
	c.bodyBegun.Store(client.Buffered() > 0)
	if expect {
		client.src.received = &c.bodyBegun
	}
}

func (c *responseConn) uploadDone() {
	now := time.Now()
	c.sentAt.Store(&now)
}

func (c *responseConn) abortRead() {
	c.reads.stop(time.Now(), c.Conn)
}

func (c *responseConn) resumeRead() {
	c.reads.resume(c.Conn)
}
