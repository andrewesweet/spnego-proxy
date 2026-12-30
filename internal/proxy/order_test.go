package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"
)

type deadlineHook struct {
	net.Conn
	before func()
}

func (c deadlineHook) SetReadDeadline(t time.Time) error {
	c.before()
	return c.Conn.SetReadDeadline(t)
}

func pipeConn(t *testing.T) (near, far net.Conn) {
	t.Helper()
	near, far = net.Pipe()
	t.Cleanup(func() { _, _ = near.Close(), far.Close() })
	return near, far
}

func expectInTime(t *testing.T, what string, f func() error, want error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		if !errors.Is(err, want) {
			t.Errorf("%s gave %v, want %v", what, err, want)
		}
	case <-time.After(time.Second):
		t.Errorf("%s did not end", what)
	}
}

func TestIdleCopyNoticesCutAfterDeadline(t *testing.T) {
	near, _ := pipeConn(t)
	clock := newTunnelClock(time.Minute)
	h := &tunnelHalf{src: cutConn{near, clock}, dst: near, halfStart: &halfStart{reader: bufio.NewReader(near)}}
	expectInTime(t, "the copy", func() error { _, err := h.idleCopy(clock); return err }, net.ErrClosed)
}

func TestCutIsKnownBeforeItsDeadline(t *testing.T) {
	near, far := pipeConn(t)
	tun := newTunnel(nil, nil, nil, nil, time.Minute)
	known := true
	hook := func() { known = known && tun.clock.reads.stopped() }
	tun.halves[0].src, tun.halves[1].src = deadlineHook{near, hook}, deadlineHook{far, hook}
	tun.cut("idle_timeout")
	if !known {
		t.Error("a read can replace the deadline of the cut and not notice")
	}
}

func TestEndOfTLS12IsKnownBeforeItsDeadline(t *testing.T) {
	_, conn, peer, _ := newTunnelTestConnections(t, "tls12")
	tun := newTunnel(conn, peer, nil, nil, time.Minute)
	tun.force = t.Context()
	known := false
	tun.halves[1].dst = deadlineHook{conn, func() { known = tun.clock.reads.stopped() }}
	tun.ended(halfResult{1, nil})
	if tun.reason != "completed" || !known {
		t.Errorf("the tunnel ended with %q, and a read notices it: %t", tun.reason, known)
	}
	waitForDone(t, tun.tlsReply)
}

func TestAbortedReadIsKnownBeforeItsDeadline(t *testing.T) {
	near, _ := pipeConn(t)
	known := false
	c := newResponseConn(nil, time.Minute)
	c.Conn = deadlineHook{near, func() { known = c.reads.stopped() }}
	c.abortRead()
	if !known {
		t.Error("a read can replace the deadline of the abort and not notice")
	}
}

func TestResponseReadNoticesAbortAfterDeadline(t *testing.T) {
	near, _ := pipeConn(t)
	c := newResponseConn(nil, time.Minute)
	c.Conn = deadlineHook{near, func() { c.reads.flag.Store(true) }}
	expectInTime(t, "the read", func() error { _, err := c.Read(make([]byte, 1)); return err }, os.ErrDeadlineExceeded)
}

func TestReleasedBufferIsNotFlushed(t *testing.T) {
	near, _ := pipeConn(t)
	client, sent := pipeConn(t)
	go func() { _, _ = io.Copy(io.Discard, sent) }()
	server := newResponseConn(near, 0)
	resp := &http.Response{
		StatusCode: http.StatusOK, ProtoMajor: 1, ProtoMinor: 1, ContentLength: 2, Header: http.Header{},
		Body: io.NopCloser(bytes.NewReader([]byte("ok"))), Request: &http.Request{Method: http.MethodGet, ProtoMajor: 1, ProtoMinor: 1},
	}
	if err := relayResponse(client, resp, server); err != nil {
		t.Fatal(err)
	}
	if server.beforeWait != nil {
		t.Error("the connection still knows the buffer")
	}
}

func TestTargetWriterSpeaksOfItsCallersBytes(t *testing.T) {
	var out bytes.Buffer
	w := &targetWriter{conn: &out, path: "/a/longer/path"}
	line := "GET / HTTP/1.1\r\n"
	if n, err := io.WriteString(w, line); n != len(line) || err != nil {
		t.Errorf("wrote %d, %v, want %d", n, err, len(line))
	}
	if got := out.String(); got != "GET /a/longer/path HTTP/1.1\r\n" {
		t.Errorf("sent %q", got)
	}
	out.Reset()
	if _, err := io.WriteString(&targetWriter{conn: &out, path: "/x"}, "GET /other HTTP/1.1\r\n"); err == nil || out.Len() > 0 {
		t.Errorf("an unknown request line went out: %q, %v", out.String(), err)
	}
}

type readyWithoutBreaker struct{ stubTokenProvider }

func TestBreakerIsNotPassedBy(t *testing.T) {
	inner := &readyWithoutBreaker{stubTokenProvider{token: "tok"}}
	if _, ok := readyGrant(inner); !ok {
		t.Fatal("the source has no token at hand")
	}
	if _, ok := readyGrant(NewCircuitBreakerTokenProvider(inner, 1, time.Hour)); ok {
		t.Error("a token came around the breaker")
	}
}

type lateListener struct {
	net.Listener
	closed chan struct{}
	conn   net.Conn
	given  bool
}

func (l *lateListener) Accept() (net.Conn, error) {
	<-l.closed
	if l.given {
		return nil, net.ErrClosed
	}
	l.given = true
	time.Sleep(50 * time.Millisecond)
	return l.conn, nil
}

func (l *lateListener) Close() error { close(l.closed); return nil }

func TestServeWaitsForAClientOfTheLastMoment(t *testing.T) {
	near, far := newTunnelTestTCPPair(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	Serve(ctx, &lateListener{closed: make(chan struct{}), conn: near}, defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "tok"}), time.Minute)
	if _, err := near.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the client is still open: %v", err)
	}
	_ = far.Close()
}

func TestFailedWriteCountsForTheDestination(t *testing.T) {
	near, far := pipeConn(t)
	tun := newTunnel(near, far, nil, nil, time.Minute)
	tun.halves[0].destinationFailed = true
	tun.ended(halfResult{0, io.ErrClosedPipe})
	if tun.reason != "remote_aborted" {
		t.Errorf("the tunnel ended with %q", tun.reason)
	}
}

func TestShutdownKnowsATunnelBeforeItsAgreement(t *testing.T) {
	_, conn := newTunnelTestTCPPair(t)
	peer, _ := newTunnelTestTCPPair(t)
	near := newDirectConn(conn)
	cfg := defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "tok"})
	cfg.force, cfg.tunnels = t.Context(), new(sync.RWMutex)
	s := newClientSession(t.Context(), near, cfg)
	s.stopForce = func() bool { return true }
	s.commitTunnel(&http.Request{Host: "a.example:443"}, peer, newHeadReader(peer), nil, []byte("agreed"), false)
	if cfg.tunnels.TryLock() {
		t.Error("Serve can return before the tunnel ends")
	}
	if s.tunnel.halves[0].src != plainConn(near) || s.reqReader.src.conn != plainConn(near) {
		t.Error("the tunnel reads through the connection for requests")
	}
	s.tunnel.leaveGroup()
	if !cfg.tunnels.TryLock() {
		t.Error("the end of the tunnel does not let Serve return")
	}
}
