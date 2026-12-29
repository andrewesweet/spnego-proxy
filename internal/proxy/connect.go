package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const keepAliveProbes = 9

func (s *ClientSession) configureKeepAlives(server net.Conn) {
	if !s.cfg.clientKeepAlive {
		configureKeepAlive(s.conn, s.cfg.KeepAlive)
	}
	configureKeepAlive(server, s.cfg.KeepAlive)
}

func configureKeepAlive(conn net.Conn, period time.Duration) {
	if tc, ok := transportOf(conn).(*net.TCPConn); ok {
		if period <= 0 {
			_ = tc.SetKeepAlive(false)
			return
		}
		_ = tc.SetKeepAliveConfig(net.KeepAliveConfig{
			Enable: true, Idle: period, Interval: period, Count: keepAliveProbes,
		})
	}
}

func closeWrite(conn net.Conn) error {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

var errTunnelIdle = errors.New("tunnel idle timeout")

type tunnelClock struct {
	probe   *time.Timer
	watches atomic.Int32
	stopped atomic.Bool
	timeout time.Duration
	origin  time.Time
	last    atomic.Int64

	arriving atomic.Int64
}

func newTunnelClock(timeout time.Duration) *tunnelClock {
	return &tunnelClock{timeout: timeout, origin: time.Now()}
}

const abortPollInterval = 20 * time.Millisecond

func (c *tunnelClock) startWatch() *time.Timer {
	c.probe = time.NewTimer(abortPollInterval)
	c.probe.Stop()
	return c.probe
}

func (c *tunnelClock) watchWrite() {
	if c.watches.Add(1) == 1 && c.probe != nil {
		c.probe.Reset(abortPollInterval)
	}
}

func (c *tunnelClock) writeDone() { c.watches.Add(-1) }

func (c *tunnelClock) pollNeeded() bool {
	if c.watches.Load() == 0 {
		return false
	}
	c.probe.Reset(abortPollInterval)
	return true
}

type watchedWriter struct {
	io.Writer
	clock *tunnelClock
}

func (w watchedWriter) Write(p []byte) (int, error) {
	w.clock.watchWrite()
	n, err := w.Writer.Write(p)
	w.clock.writeDone()
	return n, err
}

func (c *tunnelClock) touch() { c.touchAt(time.Since(c.origin)) }

func (c *tunnelClock) touchAt(elapsed time.Duration) {
	now := int64(elapsed)
	for last := c.last.Load(); now > last; last = c.last.Load() {
		if c.last.CompareAndSwap(last, now) {
			return
		}
	}
}

func (c *tunnelClock) quietFor() time.Duration {
	return c.quietForSince(time.Since)
}

func (c *tunnelClock) latest() int64 {
	last := c.last.Load()
	if arriving := c.arriving.Load(); arriving != 0 {
		last = max(last, arriving)
	}
	return last
}

func (c *tunnelClock) quietForSince(since func(time.Time) time.Duration) time.Duration {
	for {
		last := c.latest()
		elapsed := since(c.origin)
		if c.latest() == last {
			return elapsed - time.Duration(last)
		}
	}
}

func (c *tunnelClock) idle() bool { return c.quietFor() >= c.timeout }

func (c *tunnelClock) remaining() time.Duration { return c.timeout - c.quietFor() }

func (h *tunnelHalf) idleCopy(clock *tunnelClock) (int64, error) {
	dst, src, srcConn := h.dst, h.reader, h.src
	if clock.timeout <= 0 {
		var out io.Writer = dst
		if _, ok := transportOf(srcConn).(*net.TCPConn); ok {
			out = watchedWriter{dst, clock}
		}
		n, err := io.Copy(out, src)
		var op *net.OpError
		h.destinationFailed = errors.As(err, &op) && op.Op == "write"
		return n, err
	}
	bufp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufp)
	buf := *bufp
	var total int64
	for {
		if clock.stopped.Load() {
			return total, net.ErrClosed
		}
		remaining := clock.remaining()
		if remaining <= 0 {
			return total, errTunnelIdle
		}
		_ = srcConn.SetReadDeadline(time.Now().Add(remaining))
		if clock.stopped.Load() {
			return total, net.ErrClosed
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			clock.touch()
			nw, writeErr := (watchedWriter{dst, clock}).Write(buf[:n])
			total += int64(nw)
			if writeErr != nil {
				h.destinationFailed = true
				return total, writeErr
			}
		}
		if readErr != nil {
			_ = srcConn.SetReadDeadline(time.Time{})
			if isTimeoutError(readErr) {
				if !clock.idle() {
					continue
				}
				return total, errTunnelIdle
			}
			if errors.Is(readErr, io.EOF) {
				return total, nil
			}
			return total, readErr
		}
	}
}

func isExpectedCloseError(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	return false
}

func isTimeoutError(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func logForwardError(err error, fromAddr, toAddr net.Addr) {
	if err == nil {
		return
	}
	switch {
	case errors.Is(err, errTunnelIdle):
		slog.Debug("tunnel closed after idle timeout", "from", fromAddr, "to", toAddr)
	case isTimeoutError(err), isExpectedCloseError(err):
		slog.Debug("forward closed", "error", err, "from", fromAddr, "to", toAddr)
	default:
		slog.Error("forward error", "error", err, "from", fromAddr, "to", toAddr)
	}
}

type tunnelReader interface {
	io.Reader
	Buffered() int
}

type tunnel struct {
	halves                   [2]tunnelHalf
	clock                    *tunnelClock
	force                    context.Context
	target, upstream, reason string
	cutAt                    time.Time
	tlsReply                 chan struct{}
	finished                 [2]bool
	closed                   [2]bool
	clientEndSent            atomic.Bool
	loop                     loopTunnel
	group                    *sync.RWMutex
	place                    sessionSlots
}

func (t *tunnel) release() {
	t.place.release()
	t.place = nil
}

type tunnelHalf struct {
	sent     int64
	dst, src net.Conn
	*halfStart
	loopHalf
}

type halfStart struct {
	agreement []byte
	reader    tunnelReader
}

func newTunnel(client, server net.Conn, clientReader, serverReader tunnelReader, idleTimeout time.Duration) *tunnel {
	t := &tunnel{clock: newTunnelClock(idleTimeout)}
	t.halves[0] = tunnelHalf{dst: server, src: client, halfStart: &halfStart{reader: clientReader}}
	t.halves[1] = tunnelHalf{dst: client, src: server, halfStart: &halfStart{reader: serverReader}}
	return t
}

type halfResult struct {
	direction int
	err       error
}

func (t *tunnel) run() {
	done := make(chan struct{})
	t.carry(func() { close(done) })
	<-done
}

func (t *tunnel) carry(done func()) {
	if !t.joinLoop(done) {
		t.serveAlone(done)
	}
}

func (t *tunnel) serveAlone(done func()) {
	t.coordinate()
	tunnelMemory.changed()
	t.end(done)
}

func (t *tunnel) end(done func()) {
	t.logClosed()
	t.leaveGroup()
	t.release()
	done()
}

func (t *tunnel) coordinate() {
	if t.force == nil {
		t.force = context.Background()
	}
	client := trackTunnelActivity(t.halves[0].src, t.clock)
	server := trackTunnelActivity(t.halves[1].src, t.clock)
	t.halves[0].src, t.halves[1].dst = client, client
	t.halves[1].src, t.halves[0].dst = server, server
	tick := t.clock.startWatch()
	defer tick.Stop()
	done := make(chan halfResult, 2)
	for i := range t.halves {
		go t.forward(i, done)
	}
	stop := t.force.Done()
	for !t.finished[0] || !t.finished[1] || !t.closed[0] || !t.closed[1] {
		select {
		case result := <-done:
			t.finished[result.direction] = true
			t.clock.watchWrite()
			if t.reason == "" {
				t.ended(result)
			} else if t.reason == "client_aborted" && result.direction == 1 && result.err == nil && t.tls12() && !t.closed[1] {
				t.replyTLS12()
			}
			if t.reason == "completed" && t.tlsReply != nil && t.finished[0] {
				raw := transportOf(t.halves[0].src)
				drainClient(t.force, raw, t.cutAt.Add(lingerTimeout))
				_ = raw.Close()
				t.closed[0] = true
			}
		case <-tick.C:
			if !t.clock.pollNeeded() {
				continue
			}
			if t.reason == "" {
				for i := range t.halves {
					if socketAborted(t.halves[i].src, !t.finished[1-i]) {
						t.cut(abortReason(i))
						break
					}
				}
			}
		case <-stop:
			stop = nil
			t.cut("shutdown")
			if t.reason == "completed" {
				continue
			}
			for i := range t.halves {
				t.reset(i)
			}
		}
		if t.reason != "" && t.reason != "completed" {
			t.drain()
		}
	}
	if t.tlsReply != nil {
		<-t.tlsReply
	}
}

func (t *tunnel) logClosed() {
	client := t.halves[0].src.RemoteAddr()
	attrs := []any{"client_addr", client.String(), "target", t.target, "reason", t.reason, "bytes_up", t.halves[0].sent, "bytes_down", t.halves[1].sent}
	if t.upstream != "" {
		attrs = append(attrs, "upstream_addr", t.upstream)
	}
	slog.Info("tunnel closed", attrs...)
}

func abortReason(side int) string {
	if side == 0 {
		return "client_aborted"
	}
	return "remote_aborted"
}

func (t *tunnel) forward(i int, done chan<- halfResult) {
	h := &t.halves[i]
	if debugLogging() {
		slog.Debug("forward start", "from", h.src.RemoteAddr(), "to", h.dst.RemoteAddr())
		defer slog.Debug("forward done", "from", h.src.RemoteAddr(), "to", h.dst.RemoteAddr())
	}
	err := h.copy(t.clock)
	// A TLS alert can block behind a full send buffer.
	if tc, ok := h.dst.(*upstreamTLSConn); ok && !t.tls12() && err == nil && !t.clock.stopped.Load() {
		if socketAborted(h.src, !t.clientEndSent.Load()) {
			err = syscall.ECONNRESET
		} else {
			t.clock.watchWrite()
			err = tc.CloseWrite()
			t.clock.writeDone()
			h.destinationFailed = err != nil
		}
	}
	if err != nil {
		logForwardError(err, h.src.RemoteAddr(), h.dst.RemoteAddr())
	}
	done <- halfResult{i, err}
}

func (t *tunnel) ended(r halfResult) {
	i := r.direction
	h := &t.halves[i]
	// The kernel reports a reset once. A write may have taken it, and this side then sees EOF.
	if socketAborted(h.src, !t.finished[1-i]) {
		t.cut(abortReason(i))
		return
	}
	if r.err != nil {
		if socketAborted(h.dst, true) {
			t.cut(abortReason(1 - i))
			return
		}
		switch {
		case errors.Is(r.err, errTunnelIdle):
			t.cut("idle_timeout")
		case isTimeoutError(r.err):
			t.cut("write_timeout")
		case h.destinationFailed || errors.Is(r.err, syscall.EPIPE):
			t.cut(abortReason(1 - i))
		default:
			t.cut(abortReason(i))
		}
		return
	}
	if t.tls12() {
		if i == 0 {
			return
		}
		t.reason = "completed"
		t.cutAt = time.Now()
		t.clock.stopped.Store(true)
		client := transportOf(h.dst)
		_ = client.SetReadDeadline(t.cutAt)
		t.replyTLS12()
		_ = closeWrite(client)
		return
	}
	if _, tlsDst := h.dst.(*upstreamTLSConn); !tlsDst {
		if i == 1 {
			t.clientEndSent.Store(true)
		}
		if err := closeWrite(h.dst); err != nil {
			if isTimeoutError(err) {
				t.cut("write_timeout")
			} else {
				t.cut(abortReason(1 - i))
			}
			return
		}
	}
	if t.finished[1-i] {
		t.reason = "completed"
		for j := range t.halves {
			_ = transportOf(t.halves[j].src).Close()
			t.closed[j] = true
		}
	}
}

func (t *tunnel) tls12() bool {
	tc, ok := t.halves[1].src.(*upstreamTLSConn)
	return ok && tc.ConnectionState().Version == tls.VersionTLS12
}

func (t *tunnel) replyTLS12() {
	tc := t.halves[1].src.(*upstreamTLSConn)
	t.closed[1] = true
	t.tlsReply = make(chan struct{})
	_ = tc.transport.SetWriteDeadline(time.Now())
	tc.transport.clock.Store(nil)
	ctx, cancel := context.WithDeadline(t.force, t.cutAt.Add(lingerTimeout))
	go func() {
		defer close(t.tlsReply)
		defer cancel()
		stop := context.AfterFunc(ctx, func() { _ = tc.transport.Close() })
		defer stop()
		_ = tc.CloseWrite()
		_ = tc.transport.Close()
	}()
}

func transportOf(conn net.Conn) net.Conn {
	conn = plainConn(conn)
	if tc, ok := conn.(*upstreamTLSConn); ok {
		return tc.transport.Conn
	}
	if tc, ok := conn.(*tunnelConn); ok {
		return plainConn(tc.Conn)
	}
	return conn
}

func (t *tunnel) reset(side int) {
	if t.closed[side] {
		return
	}
	resetConn(transportOf(t.halves[side].src))
	t.closed[side] = true
}

func resetConn(conn net.Conn) {
	if tcp, ok := conn.(interface{ SetLinger(int) error }); ok {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
}

func (t *tunnel) cut(reason string) {
	if t.reason != "" {
		return
	}
	t.reason = reason
	t.clock.stopped.Store(true)
	t.cutAt = time.Now()
	for i := range t.halves {
		if reason == abortReason(i) {
			t.reset(i)
			continue
		}
		c := transportOf(t.halves[i].src)
		_ = c.SetReadDeadline(t.cutAt)
		until := t.cutAt
		if reason == abortReason(1-i) {
			until = until.Add(lingerTimeout)
		}
		_ = c.SetWriteDeadline(until)
	}
}

func (t *tunnel) drain() {
	for i := range t.halves {
		if t.closed[i] {
			continue
		}
		c := transportOf(t.halves[i].src)
		if time.Since(t.cutAt) >= lingerTimeout || t.finished[1-i] && acknowledged(c) {
			t.reset(i)
			continue
		}
		_ = c.SetReadDeadline(t.cutAt)
	}
}

func (h *tunnelHalf) copy(clock *tunnelClock) error {
	if h.agreement != nil {
		client, _ := h.dst.(*tunnelConn)
		if client != nil {
			client.agreeing = true
		}
		_, err := (watchedWriter{h.dst, clock}).Write(h.agreement)
		if client != nil {
			client.agreeing = false
		}
		h.agreement = nil
		if err != nil {
			h.destinationFailed = true
			return err
		}
	}
	n, err := h.idleCopy(clock)
	h.sent = n
	return err
}

func forwardTunnel(conn, peerConn net.Conn, reqReader, peerReader tunnelReader, idleTimeout time.Duration) {
	newTunnel(conn, peerConn, reqReader, peerReader, idleTimeout).run()
}
