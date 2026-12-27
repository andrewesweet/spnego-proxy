package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"time"
)

// enableKeepAlive enables TCP keepalive on conn with the given period.
// Non-TCP connections (e.g. net.Pipe in tests) are silently skipped.
func enableKeepAlive(conn net.Conn, period time.Duration) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(period)
	}
}

// closeWrite calls CloseWrite on conn if the underlying type supports it.
// This signals the remote peer that no more data will be sent on this half
// of the connection, allowing it to read EOF and finish gracefully.
func closeWrite(conn net.Conn) error {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// errTunnelIdle reports that a CONNECT tunnel was closed because neither of
// its directions made observable transport progress for the whole idle timeout.
var errTunnelIdle = errors.New("tunnel idle timeout")

// tunnelClock measures idleness for a whole CONNECT tunnel rather than for a
// single direction: both halves record observed transport progress in the same
// timestamp.
type tunnelClock struct {
	timeout time.Duration
	origin  time.Time
	last    atomic.Int64 // Nanoseconds since origin of the latest observed transport progress
}

// newTunnelClock returns a clock measuring idleness against timeout. A timeout
// of zero disables the idle check.
func newTunnelClock(timeout time.Duration) *tunnelClock {
	return &tunnelClock{timeout: timeout, origin: time.Now()}
}

// touch records observed transport progress.
func (c *tunnelClock) touch() { c.touchAt(time.Since(c.origin)) }

func (c *tunnelClock) touchAt(elapsed time.Duration) {
	now := int64(elapsed)
	for last := c.last.Load(); now > last; last = c.last.Load() {
		if c.last.CompareAndSwap(last, now) {
			return
		}
	}
}

// quietFor reports how long the tunnel has had no observed transport progress.
func (c *tunnelClock) quietFor() time.Duration {
	return c.quietForSince(time.Since)
}

func (c *tunnelClock) quietForSince(since func(time.Time) time.Duration) time.Duration {
	for {
		last := c.last.Load()
		elapsed := since(c.origin)
		if c.last.Load() == last {
			return elapsed - time.Duration(last)
		}
	}
}

// idle reports whether neither direction made observed progress for the timeout.
func (c *tunnelClock) idle() bool { return c.quietFor() >= c.timeout }

// remaining reports how much of the idle budget is left before the tunnel is
// considered idle in both directions. It is not positive once the budget is
// spent.
func (c *tunnelClock) remaining() time.Duration { return c.timeout - c.quietFor() }

// idleCopy copies from src to dst while the tunnel as a whole stays active.
//
// Before each read it arms the read deadline on srcConn from the tunnel's
// remaining idle budget, and after each successful read it records the traffic
// in clock. A read that times out only ends the copy when neither direction
// has made observable transport progress within the timeout; otherwise the
// loop rearms the deadline. Destination connections arm a deadline before each
// transport write and record bytes accepted for writing. A one-way transfer
// stays open while this progress occurs within the timeout. TCP window
// withholding beyond the timeout counts as inactivity even if the remote
// application continues reading. A zero timeout disables the idle check and
// falls back to plain io.Copy.
func idleCopy(dst net.Conn, src io.Reader, srcConn net.Conn, clock *tunnelClock) (int64, error) {
	if clock.timeout <= 0 {
		return io.Copy(dst, src)
	}
	bufp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufp)
	buf := *bufp
	var total int64
	for {
		remaining := clock.remaining()
		if remaining <= 0 {
			return total, errTunnelIdle
		}
		_ = srcConn.SetReadDeadline(time.Now().Add(remaining))
		n, readErr := src.Read(buf)
		if n > 0 {
			clock.touch()
			nw, writeErr := dst.Write(buf[:n])
			total += int64(nw)
			if writeErr != nil {
				return total, writeErr
			}
		}
		if readErr != nil {
			_ = srcConn.SetReadDeadline(time.Time{}) // clear deadline
			if isTimeoutError(readErr) {
				if !clock.idle() {
					continue // the other direction is still moving data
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

// isExpectedCloseError reports whether err is a normal connection-teardown
// error that does not warrant ERROR-level logging. EOF, broken pipe,
// connection reset, and use-of-closed-connection are all routine in proxy
// forwarding — one side simply closed first.
func isExpectedCloseError(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	return false
}

// isTimeoutError reports whether err is a deadline expiry. In a tunnel copy a
// timeout means the idle timeout or a write deadline did its job, which is
// routine teardown rather than a proxy fault.
func isTimeoutError(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// logForwardError logs a data-forwarding error at the appropriate level:
// Debug for routine connection teardown (see isExpectedCloseError), an idle
// timeout, or a write deadline expiry; Error otherwise. It is a no-op when err
// is nil.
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

// tunnelReader holds what arrived behind a message head, followed by the rest of
// its connection.
type tunnelReader interface {
	io.Reader
	Buffered() int
}

// tunnel is an open CONNECT tunnel between two connections, which it owns.
type tunnel struct {
	halves                   [2]tunnelHalf // client to server, server to client
	clock                    *tunnelClock
	force                    context.Context
	target, upstream, reason string
	cutAt                    time.Time
	finished                 [2]bool
	closed                   [2]bool
}

// tunnelHalf is one direction of a tunnel. It lives in the tunnel and not on a
// stack, because an open tunnel is mostly idle and there may be thousands.
type tunnelHalf struct {
	sent     int64
	writing  bool
	dst, src net.Conn
	reader   tunnelReader // reads src; nil once it is used up
}

func newTunnel(client, server net.Conn, clientReader, serverReader tunnelReader, idleTimeout time.Duration) *tunnel {
	t := &tunnel{clock: newTunnelClock(idleTimeout)}
	client = trackTunnelActivity(client, t.clock)
	server = trackTunnelActivity(server, t.clock)
	t.halves[0] = tunnelHalf{dst: server, src: client, reader: clientReader}
	t.halves[1] = tunnelHalf{dst: client, src: server, reader: serverReader}
	return t
}

// The two copies own their counters. The coordinator owns the close
// decision, so a copy woken by a cut cannot turn it into a clean FIN.
type halfResult struct {
	direction int
	err       error
}

func (t *tunnel) run() {
	if t.force == nil {
		t.force = context.Background()
	}
	client := t.halves[0].src.RemoteAddr()
	done := make(chan halfResult, 2)
	for i := range t.halves {
		go t.forward(i, done)
	}
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	stop := t.force.Done()
	for !t.finished[0] || !t.finished[1] || !t.closed[0] || !t.closed[1] {
		select {
		case result := <-done:
			t.finished[result.direction] = true
			if t.reason == "" {
				t.ended(result)
			}
		case <-tick.C:
			if t.reason == "" {
				for i := range t.halves {
					if socketAborted(t.halves[i].src) {
						t.cut(abortReason(i))
						break
					}
				}
			}
		case <-stop:
			stop = nil
			t.cut("shutdown")
			for i := range t.halves {
				t.reset(i)
			}
		}
		if t.reason != "" && t.reason != "completed" {
			t.drain()
		}
	}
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
	if err != nil {
		logForwardError(err, h.src.RemoteAddr(), h.dst.RemoteAddr())
	}
	done <- halfResult{i, err}
}

func (t *tunnel) ended(r halfResult) {
	i := r.direction
	h := &t.halves[i]
	if r.err != nil {
		switch {
		case errors.Is(r.err, errTunnelIdle):
			t.cut("idle_timeout")
		case isTimeoutError(r.err):
			t.cut("write_timeout")
		case h.writing || errors.Is(r.err, syscall.EPIPE):
			t.cut(abortReason(1 - i))
		default:
			t.cut(abortReason(i))
		}
		return
	}
	if tc, ok := t.halves[1].src.(*upstreamTLSConn); ok && tc.ConnectionState().Version == tls.VersionTLS12 {
		if i == 0 {
			return
		}
		_ = tc.CloseWrite()
		_ = tc.transport.Close()
		t.closed[1] = true
		t.reason = "completed"
		finishClientConn(t.force, h.dst)
		_ = h.dst.Close()
		t.closed[0] = true
		return
	}
	if err := closeWrite(h.dst); err != nil {
		if isTimeoutError(err) {
			t.cut("write_timeout")
		} else {
			t.cut(abortReason(1 - i))
		}
		return
	}
	if t.finished[1-i] {
		t.reason = "completed"
		for j := range t.halves {
			_ = transportOf(t.halves[j].src).Close()
			t.closed[j] = true
		}
	}
}

func transportOf(conn net.Conn) net.Conn {
	if tc, ok := conn.(*upstreamTLSConn); ok {
		return tc.transport.Conn
	}
	if tc, ok := conn.(*tunnelConn); ok {
		return tc.Conn
	}
	return conn
}

func (t *tunnel) reset(side int) {
	if t.closed[side] {
		return
	}
	conn := transportOf(t.halves[side].src)
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
	t.closed[side] = true
}

func (t *tunnel) cut(reason string) {
	if t.reason != "" {
		return
	}
	t.reason = reason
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

// A reset discards unacknowledged bytes. Wait for each destination
// separately and give a blocked survivor at most F to take held bytes.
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
	sockets := newSocketCopier(h.dst, h.src, clock)
	if sockets == nil {
		n, err := idleCopy(h.dst, h.reader, h.src, clock)
		h.sent = n
		var op *net.OpError
		h.writing = errors.As(err, &op) && op.Op == "write"
		return err
	}
	if err := h.drainReader(); err != nil {
		return err
	}
	err := sockets.copy()
	h.sent += sockets.sent
	h.writing = sockets.writing
	return err
}

// drainReader writes the bytes that the reader holds, and drops it.
func (h *tunnelHalf) drainReader() error {
	reader := h.reader
	h.reader = nil
	if reader.Buffered() == 0 {
		return nil
	}
	bufp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufp)
	for reader.Buffered() > 0 {
		n, err := reader.Read((*bufp)[:min(len(*bufp), reader.Buffered())])
		if err != nil {
			return err
		}
		nw, err := h.dst.Write((*bufp)[:n])
		h.sent += int64(nw)
		if err != nil {
			h.writing = true
			return err
		}
	}
	return nil
}

// forwardTunnel runs a tunnel between the two connections.
func forwardTunnel(conn, peerConn net.Conn, reqReader, peerReader tunnelReader, idleTimeout time.Duration) {
	newTunnel(conn, peerConn, reqReader, peerReader, idleTimeout).run()
}

// handleConnectTunnel manages the CONNECT tunnel lifecycle per RFC 9110 §9.3.6.
// It reads the upstream response before forwarding any client payload (D6),
// relays the response to the client (D7), and returns the tunnel to run only
// after a 2xx is confirmed. Without a tunnel the caller keeps proxyConn.
func handleConnectTunnel(conn net.Conn, server *responseConn, reqReader, upstreamReader *headReader, req *http.Request, pseudonym, clientAddr string, idleTimeout time.Duration) *tunnel {
	proxyConn := server.Conn
	resp, clientErr, err := readThroughInterim(conn, req, func() (*http.Response, error) { //nolint:bodyclose // S3: resp.Body is the raw tunnel stream; closing it would shut down the TCP connection we forward below.
		return readUpstreamResponse(upstreamReader, req, pseudonym)
	}, nil)
	if clientErr != nil {
		logForwardError(clientErr, proxyConn.RemoteAddr(), conn.RemoteAddr())
		return nil
	}
	if err != nil {
		handleUpstreamResponseError(conn, proxyConn, req, err, clientAddr)
		return nil
	}

	// D7 (RFC 9110 §9.3.6): relay the upstream's actual response to the
	// client. We never synthesise our own 2xx here.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Upstream rejected the CONNECT — forward the full response
		// including any rejection body (e.g. HTML error page).
		// Non-2xx is terminal, so Content-Length/Connection are fine.
		// Connection is cleaned up by deferred conn.Close() in
		// handleClient (D5).
		if err := relayResponse(conn, resp, server); err != nil {
			logForwardError(err, proxyConn.RemoteAddr(), conn.RemoteAddr())
		}
		slog.Debug("upstream rejected CONNECT", "status", resp.StatusCode, "client_addr", clientAddr)
		return nil
	}

	// For 2xx CONNECT responses, write a raw status line instead of using
	// resp.Write, which emits Content-Length: 0 and Connection: close —
	// headers that cause Bun/undici clients to close the connection before
	// the TLS handshake through the tunnel can begin.
	if err := writeConnectOK(conn, resp); err != nil {
		logForwardError(err, proxyConn.RemoteAddr(), conn.RemoteAddr())
		return nil
	}

	slog.Debug("CONNECT tunnel established", "client_addr", clientAddr, "upstream_addr", proxyConn.RemoteAddr())
	return newUpstreamTunnel(conn, server, reqReader, upstreamReader, idleTimeout)
}

// newUpstreamTunnel returns a tunnel over the connection of server, on which
// from now on only the idle timeout applies.
func newUpstreamTunnel(conn net.Conn, server *responseConn, reqReader, upstreamReader *headReader, idleTimeout time.Duration) *tunnel {
	upstreamReader.src.conn = server.Conn
	_ = server.SetReadDeadline(time.Time{})
	return newTunnel(conn, server.Conn, reqReader, upstreamReader, idleTimeout)
}
