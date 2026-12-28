package proxy

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type tunnelConn struct {
	net.Conn
	clock        atomic.Pointer[tunnelClock]
	writeClosed  atomic.Bool
	tlsTransport bool

	// After keepRecords a write that its deadline stops has the rest here, and
	// so has every write after it. See keepRecords.
	keeps  atomic.Bool
	keepMu sync.Mutex
	kept   []byte
}

// keepRecords makes the TLS connection above survive a write that is stopped. TLS
// cannot go on after half a record. So the connection takes the whole record and
// sendKept passes the rest on later. The caller sets a write deadline in the past
// after this. The TLS connection then begins no other record but an alert.
func (c *tunnelConn) keepRecords() { c.keeps.Store(true) }

func (c *tunnelConn) hasKept() bool {
	c.keepMu.Lock()
	defer c.keepMu.Unlock()
	return c.kept != nil
}

// keep puts p behind the kept bytes. It reports false if p can go out directly.
func (c *tunnelConn) keep(p []byte, first bool) bool {
	if !c.keeps.Load() {
		return false
	}
	c.keepMu.Lock()
	defer c.keepMu.Unlock()
	if c.kept == nil && !first {
		return false
	}
	c.kept = append(c.kept, p...)
	return true
}

// sendKept writes the kept bytes. It waits for the server without a limit, until
// somebody closes the connection.
func (c *tunnelConn) sendKept() error {
	for {
		c.keepMu.Lock()
		p := c.kept
		if len(p) == 0 {
			c.kept = nil
			c.keepMu.Unlock()
			return nil
		}
		c.kept = []byte{} // what comes meanwhile has to wait behind p
		c.keepMu.Unlock()
		_ = c.SetWriteDeadline(time.Time{})
		if _, err := c.Conn.Write(p); err != nil {
			return err
		}
	}
}

// crypto/tls accepts a transport FIN between records as EOF. For a proxy
// this must remain distinguishable from the peer's authenticated close_notify.
func (c *tunnelConn) readTransport(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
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
		if n > 0 {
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
		if c.keep(p, false) {
			return len(p), nil
		}
		n, err := c.Conn.Write(p)
		if err != nil && isTimeoutError(err) && c.keep(p[n:], true) {
			return len(p), nil
		}
		return n, err
	}
	total := 0
	for len(p) > 0 {
		if err := c.SetWriteDeadline(time.Now().Add(clock.timeout)); err != nil {
			return total, err
		}
		n, err := writeTunnelChunk(c.Conn, p, clock.timeout)
		if n > 0 {
			clock.touch()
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

// tlsRecordSize is the most that one TLS record holds.
const tlsRecordSize = 16 << 10

// wholeRecords returns a TLS client that puts each write of up to tlsRecordSize
// into one record. By default the first records are smaller.
func wholeRecords(transport *tunnelConn, cfg *tls.Config) *tls.Conn {
	cfg.DynamicRecordSizingDisabled = true
	return tls.Client(transport, cfg)
}

// Write gives TLS the bytes for one record at a time, so that it begins no other
// one after keepRecords.
func (c *upstreamTLSConn) Write(p []byte) (int, error) {
	for total := 0; ; {
		if c.transport.keeps.Load() {
			return total, errUploadStopped
		}
		n, err := c.Conn.Write(p[total:min(total+tlsRecordSize, len(p))])
		if total += n; err != nil || total == len(p) {
			return total, err
		}
	}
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
