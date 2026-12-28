package proxy

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"
)

type tunnelConn struct {
	net.Conn
	clock        atomic.Pointer[tunnelClock]
	writeClosed  atomic.Bool
	tlsTransport bool
	records      tlsRecords  // read so far; for the reading goroutine only
	passesOn     atomic.Bool // what TLS writes now holds bytes of the tunnel
}

// crypto/tls accepts a transport FIN between records as EOF. For a proxy
// this must remain distinguishable from the peer's authenticated close_notify.
func (c *tunnelConn) readTransport(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.tlsTransport {
		c.records.follow(p[:n])
	}
	if c.tlsTransport && errors.Is(err, io.EOF) {
		// crypto/tls converts the unwrapped sentinel back into EOF
		// when a record ends exactly at the transport boundary.
		err = fmt.Errorf("TCP end without TLS close_notify: %w", io.ErrUnexpectedEOF)
	}
	return n, err
}

func (c *tunnelConn) Read(p []byte) (int, error) {
	clock := c.clock.Load()
	if clock == nil || clock.timeout <= 0 {
		return c.readTransport(p)
	}
	if c.tlsTransport && c.records.whole() {
		clock.arriving.Store(0) // TLS has used all of them, and asks for the next
	}
	for {
		if clock.stopped.Load() {
			return 0, net.ErrClosed
		}
		remaining := clock.remaining()
		if remaining <= 0 {
			return 0, errTunnelIdle
		}
		if err := c.SetReadDeadline(time.Now().Add(remaining)); err != nil {
			return 0, err
		}
		if clock.stopped.Load() { // see idleCopy
			return 0, net.ErrClosed
		}
		n, err := c.readTransport(p)
		switch {
		case n > 0 && c.tlsTransport:
			clock.arriving.Store(int64(time.Since(clock.origin)))
		case n > 0:
			clock.touch()
		}
		if isTimeoutError(err) && !clock.idle() {
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *tunnelConn) Write(p []byte) (int, error) {
	clock := c.clock.Load()
	if clock != nil && clock.timeout <= 0 && !clock.stopped.Load() {
		// crypto/tls adds its own five-second close_notify deadline.
		// With no idle limit only the coordinator may cut this write.
		_ = c.SetWriteDeadline(time.Time{})
	}
	if clock == nil || clock.timeout <= 0 || clock.stopped.Load() || c.writeClosed.Load() {
		return c.Conn.Write(p)
	}
	total := 0
	for len(p) > 0 {
		if err := c.SetWriteDeadline(time.Now().Add(clock.timeout)); err != nil {
			return total, err
		}
		n, err := writeTunnelChunk(c.Conn, p, clock.timeout)
		if n > 0 {
			if !c.tlsTransport || c.passesOn.Load() {
				clock.touch()
			}
			total += n
			p = p[n:]
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
	}
	return total, nil
}

func writeTunnelBuffered(conn net.Conn, p []byte, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	for {
		probe := time.Now().Add(timeout / 4)
		if deadline.Before(probe) {
			probe = deadline
		}
		if err := conn.SetWriteDeadline(probe); err != nil {
			return 0, err
		}
		n, err := conn.Write(p)
		if isTimeoutError(err) {
			if n > 0 {
				return n, nil
			}
			if time.Now().Before(deadline) {
				continue
			}
		}
		return n, err
	}
}

func (c *tunnelConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type upstreamTLSConn struct {
	*tls.Conn
	transport *tunnelConn
}

// tlsRecords follows the boundaries of the TLS records in a stream.
type tlsRecords struct {
	head [5]byte
	have int // of head
	left int // of the content
}

func (r *tlsRecords) follow(p []byte) {
	for len(p) > 0 {
		if r.left > 0 {
			n := min(r.left, len(p))
			r.left, p = r.left-n, p[n:]
			continue
		}
		n := copy(r.head[r.have:], p)
		r.have, p = r.have+n, p[n:]
		if r.have == len(r.head) {
			r.have, r.left = 0, int(r.head[3])<<8|int(r.head[4])
		}
	}
}

// whole reports whether the last record has arrived in full.
func (r *tlsRecords) whole() bool { return r.have == 0 && r.left == 0 }

// Read sets the idle clock back for bytes of the tunnel only. An alert, a session
// ticket or a new key is no progress.
func (c *upstreamTLSConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if clock := c.transport.clock.Load(); clock != nil {
		if n > 0 {
			clock.touch()
		}
		clock.arriving.Store(0)
	}
	return n, err
}

// Write marks what it passes on, because an alert or a new key is no progress.
func (c *upstreamTLSConn) Write(p []byte) (int, error) {
	c.transport.passesOn.Store(true)
	defer c.transport.passesOn.Store(false)
	return c.Conn.Write(p)
}

// CloseWrite half-closes the TLS connection. The close_notify alert is sent
// first, while the tunnel's write deadline still applies, so a peer that stops
// reading cannot make the alert write outlive the idle timeout. Only then is
// the write side marked closed, so later writes skip the deadline bookkeeping.
func (c *upstreamTLSConn) CloseWrite() error {
	err := c.Conn.CloseWrite()
	c.transport.writeClosed.Store(true)
	return err
}

func (c *upstreamTLSConn) Close() error {
	c.transport.writeClosed.Store(true)
	return c.Conn.Close()
}

func trackTunnelActivity(conn net.Conn, clock *tunnelClock) net.Conn {
	if tc, ok := conn.(*upstreamTLSConn); ok {
		tc.transport.clock.Store(clock)
		return tc
	}
	if clock.timeout <= 0 {
		return conn
	}
	c := &tunnelConn{Conn: conn}
	c.clock.Store(clock)
	return c
}
