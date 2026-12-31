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
	records      tlsRecords
	passesOn     atomic.Bool
	agreeing     bool
	cutoff       atomic.Pointer[time.Time]
	replying     atomic.Bool

	keeps atomic.Bool
	kept  keptBytes
}

// keptBytes are parts of a record that go out later. While the first of them
// waits or is on its way, all that follow wait behind it.
type keptBytes struct {
	mu      sync.Mutex
	waiting []byte
	begun   bool
}

func (k *keptBytes) add(p []byte, first bool) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.begun && !first {
		return false
	}
	k.begun = true
	k.waiting = append(k.waiting, p...)
	return true
}

func (k *keptBytes) next() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.waiting
	k.waiting, k.begun = nil, len(p) > 0
	return p
}

func (k *keptBytes) any() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.begun
}

// keepRecords makes the TLS connection above survive a write that is stopped. TLS
// cannot go on after half a record. So the connection takes the whole record and
// sendKept passes the rest on later. The caller sets a write deadline in the past
// after this. The TLS connection then begins no other record but an alert.
func (c *tunnelConn) keepRecords() { c.keeps.Store(true) }

func (c *tunnelConn) keep(p []byte, first bool) bool {
	return c.keeps.Load() && c.kept.add(p, first)
}

func (c *tunnelConn) sendKept() error {
	for p := c.kept.next(); len(p) > 0; p = c.kept.next() {
		_ = c.SetWriteDeadline(time.Time{})
		if _, err := c.Conn.Write(p); err != nil {
			return err
		}
	}
	return nil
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
		clock.arriving.Store(0)
	}
	for {
		remaining := clock.remaining()
		if remaining <= 0 {
			return 0, errTunnelIdle
		}
		if !clock.reads.arm(c.Conn, time.Now().Add(remaining)) {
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
	if clock != nil && clock.timeout <= 0 && !clock.reads.stopped() {
		// crypto/tls adds its own five-second close_notify deadline.
		// With no idle limit only the coordinator may cut this write.
		_ = c.limitWrite(time.Time{})
	}
	if clock == nil || clock.timeout <= 0 || clock.reads.stopped() || c.writeClosed.Load() {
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
		n, err := c.writeSome(p, clock)
		if n > 0 {
			if !c.agreeing && (!c.tlsTransport || c.passesOn.Load()) {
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

// writeSome ends an agreement that a client takes slowly at the idle limit, since
// it is no progress of the tunnel.
func (c *tunnelConn) writeSome(p []byte, clock *tunnelClock) (int, error) {
	stalled := time.Now().Add(clock.timeout)
	for {
		until := stalled
		if c.agreeing {
			until = earlier(until, time.Now().Add(clock.remaining()))
		}
		if err := c.limitWrite(until); err != nil {
			return 0, err
		}
		n, err := writeTunnelChunk(c, p, until)
		if n > 0 || !c.agreeing || !isTimeoutError(err) || c.cutoff.Load() != nil {
			return n, err
		}
		if clock.idle() {
			return 0, errTunnelIdle
		}
		if !time.Now().Before(stalled) {
			return 0, err
		}
	}
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// limitWrite sets first and looks second, and cutWrites stores first and sets
// second, so no write of another goroutine outlives a cut.
func (c *tunnelConn) limitWrite(until time.Time) error {
	err := c.Conn.SetWriteDeadline(until)
	var set *time.Time
	for cutoff := c.cutoff.Load(); cutoff != set; cutoff = c.cutoff.Load() {
		err, set = c.Conn.SetWriteDeadline(*cutoff), cutoff
	}
	return err
}

// SetWriteDeadline lets crypto/tls limit the alert of a reply. TLS holds back all
// other writes for that time.
func (c *tunnelConn) SetWriteDeadline(until time.Time) error {
	if c.replying.Load() {
		return c.Conn.SetWriteDeadline(until)
	}
	return c.limitWrite(until)
}

func cutWrites(conn net.Conn, until time.Time) {
	if tc, ok := conn.(*upstreamTLSConn); ok {
		conn = tc.transport
	}
	if c, ok := conn.(*tunnelConn); ok {
		c.cutoff.Store(&until)
	}
	_ = conn.SetWriteDeadline(until)
}

func writeTunnelBuffered(c *tunnelConn, p []byte, until time.Time) (int, error) {
	quarter := time.Until(until) / 4
	for {
		if err := c.limitWrite(earlier(until, time.Now().Add(quarter))); err != nil {
			return 0, err
		}
		n, err := c.Conn.Write(p)
		if isTimeoutError(err) {
			if n > 0 {
				return n, nil
			}
			if time.Now().Before(until) && c.cutoff.Load() == nil {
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

type tlsRecords struct {
	head [5]byte
	have int
	left int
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
	c.transport.passesOn.Store(true)
	defer c.transport.passesOn.Store(false)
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
