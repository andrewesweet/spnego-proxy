package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// lateDeadline holds back the read deadline that a copy sets for its idle time
// until a cut has set its own. So the later one replaces it each time.
type lateDeadline struct {
	*net.TCPConn
	cut  chan struct{}
	once sync.Once
}

func (c *lateDeadline) SetReadDeadline(at time.Time) error {
	if time.Until(at) > 0 {
		<-c.cut
		return c.TCPConn.SetReadDeadline(at)
	}
	err := c.TCPConn.SetReadDeadline(at)
	c.once.Do(func() { close(c.cut) })
	return err
}

// TestTunnelTLS12EndForceInterruptsClientDrain covers a TLS 1.2 upstream end
// while the client stays open: the end reaches the client, and cancelling the
// force context (shutdown D) ends the final drain well before F. This also holds
// if the upload sets its idle deadline just after the end has set another one.
func TestTunnelTLS12EndForceInterruptsClientDrain(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("late=%t", late), func(t *testing.T) { testTLS12EndForce(t, late) })
	}
}

// TestCommittedTunnelTLS12EndForce is the same for a tunnel that a session has
// set up. Its client reader began on the connection that the session used, and
// a cut sets its deadline on the one below.
func TestCommittedTunnelTLS12EndForce(t *testing.T) {
	client, conn, peer, upstream := newTunnelTestConnections(t, "tls12")
	force, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn = newDirectConn(conn)
	_ = conn.SetReadDeadline(time.Time{})
	s := &ClientSession{conn: conn, reqReader: newHeadReader(conn), cfg: Config{IdleTimeout: time.Minute, force: force}}
	req := &http.Request{Method: http.MethodConnect, Host: "example.test:443", ProtoMajor: 1, ProtoMinor: 1}
	s.commitTunnel(req, peer, newHeadReader(peer), nil, []byte("agreed "), false)
	expectTLS12EndForce(t, s.tunnel, client, upstream, cancel, "agreed end")
}

func testTLS12EndForce(t *testing.T, late bool) {
	client, conn, peer, upstream := newTunnelTestConnections(t, "tls12")
	if late {
		conn = &lateDeadline{TCPConn: conn.(*net.TCPConn), cut: make(chan struct{})}
	}
	force, cancel := context.WithCancel(context.Background())
	defer cancel()
	tunnel := newTunnel(conn, peer, bufio.NewReader(conn), bufio.NewReader(peer), time.Minute)
	tunnel.force = force
	expectTLS12EndForce(t, tunnel, client, upstream, cancel, "end")
}

func expectTLS12EndForce(t *testing.T, tunnel *tunnel, client, upstream net.Conn, cancel context.CancelFunc, want string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tunnel.run()
	}()

	if _, err := io.WriteString(upstream, "end"); err != nil {
		t.Fatal(err)
	}
	if err := closeWrite(upstream); err != nil {
		t.Fatalf("half-close upstream: %v", err)
	}
	if err := client.SetReadDeadline(time.Now().Add(rawIOTimeout)); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(client)
	if err != nil || string(got) != want {
		t.Fatalf("client read %q, %v; want %q and EOF", got, err, want)
	}

	start := time.Now()
	cancel()
	select {
	case <-done:
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("force context took %v to interrupt final drain, want <1s", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("force context did not interrupt final drain within 1s")
	}
}

// cutConn is cut while a read of the tunnel sets its deadline.
type cutConn struct {
	net.Conn
	clock *tunnelClock
}

func (c cutConn) SetReadDeadline(at time.Time) error {
	c.clock.stopped.Store(true)
	if err := c.Conn.SetReadDeadline(time.Now()); err != nil {
		return err
	}
	return c.Conn.SetReadDeadline(at)
}

// TestTunnelReadNoticesCutAfterDeadline checks that a read does not wait with
// the deadline that has replaced the one of a cut.
func TestTunnelReadNoticesCutAfterDeadline(t *testing.T) {
	local, remote := net.Pipe()
	defer func() { _ = local.Close() }()
	defer func() { _ = remote.Close() }()
	clock := newTunnelClock(time.Minute)
	c := &tunnelConn{Conn: cutConn{local, clock}}
	c.clock.Store(clock)
	done := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("read gave %v, want %v", err, net.ErrClosed)
		}
	case <-time.After(time.Second):
		t.Error("the read did not notice the cut")
	}
}

// TestTunnelTLS12EndWithBlockedUploadReachesClient checks that a TLS 1.2
// upstream end still reaches the client promptly with T=0 while the upload is
// blocked on the unread upstream.
func TestTunnelTLS12EndWithBlockedUploadReachesClient(t *testing.T) {
	client, conn, peer, upstream := newTunnelTestConnections(t, "tls12")
	tunnel := newTunnel(conn, peer, bufio.NewReader(conn), bufio.NewReader(peer), 0)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tunnel.run()
	}()

	var uploaded atomic.Int64
	uploadStopped := make(chan struct{})
	go func() {
		defer close(uploadStopped)
		buf := make([]byte, 32<<10)
		for {
			n, err := client.Write(buf)
			uploaded.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		_ = client.Close()
		<-uploadStopped
	}()

	deadline := time.Now().Add(rawIOTimeout)
	for {
		before := uploaded.Load()
		time.Sleep(100 * time.Millisecond)
		if after := uploaded.Load(); after > 0 && after == before {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("upload did not block after %d bytes", uploaded.Load())
		}
	}

	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := io.WriteString(upstream, "end"); err != nil {
		t.Fatal(err)
	}
	if err := closeWrite(upstream); err != nil {
		t.Fatalf("half-close upstream: %v", err)
	}
	got, err := io.ReadAll(client)
	if err != nil || string(got) != "end" {
		t.Fatalf("client read %q, %v; want end and EOF with upload blocked", got, err)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("client got the end after %v, want <1s", elapsed)
	}
	_ = client.Close()
	// The blocked TLS alert can use the full drain budget. On a busy
	// runner the deadline callback and tunnel goroutines still need
	// time to run. Allow two seconds here, after the prompt EOF check.
	select {
	case <-done:
	case <-time.After(lingerTimeout + 2*time.Second):
		t.Fatal("TLS shutdown exceeded the final drain budget")
	}
}

// TestTunnelSetupTimeoutSilentUpstream checks that TUNNEL-6's CONNECT setup
// timeout ends a silent upstream wait with 504 http_response_timeout.
func TestTunnelSetupTimeoutSilentUpstream(t *testing.T) {
	const setupTimeout = 200 * time.Millisecond
	const body = "spnego-proxy error: http_response_timeout\n\nTunnel setup timed out while waiting for the CONNECT response.\n\nSuggested action: Retry the request. If setup needs longer, raise -tunnel-setup-timeout.\n"

	serverAddr, events := startProbeTCPServer(t, nil)
	cfg := defaultTestConfig(serverAddr, &stubTokenProvider{token: "test-token"})
	cfg.ResponseTimeout = 0
	cfg.TunnelSetupTimeout = setupTimeout
	addr, _, _ := startServeForTest(t, cfg, time.Second)
	client := dialRawClient(t, addr)

	sent := time.Now()
	writeProxyConnect(t, client, "example.com:443")
	raw := readAllUntilClose(t, client)
	elapsed := time.Since(sent)
	assertExactProxyError(t, raw, http.StatusGatewayTimeout, "spnego-proxy; error=http_response_timeout", strconv.Itoa(len(body)), body)
	if elapsed < setupTimeout/2 || elapsed > setupTimeout+2*time.Second {
		t.Errorf("CONNECT refusal after %v, want about %v", elapsed, setupTimeout)
	}
	waitForServerClosure(t, events)
}

// TestTunnelSetupClientAbortClosesSilentUpstream checks that a client abort
// before the CONNECT commit closes an upstream that never answers.
func TestTunnelSetupClientAbortClosesSilentUpstream(t *testing.T) {
	seen := make(chan struct{}, 1)
	closed := make(chan error, 1)
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		br := bufio.NewReader(conn)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		seen <- struct{}{}
		_ = conn.SetReadDeadline(time.Now().Add(rawIOTimeout))
		_, err := br.Read(make([]byte, 1))
		closed <- err
	})

	cfg := defaultTestConfig(upstream.Addr(), &stubTokenProvider{token: "test-token"})
	cfg.ResponseTimeout = 0
	cfg.TunnelSetupTimeout = 0
	addr, _, _ := startServeForTest(t, cfg, time.Second)
	client := dialRawClient(t, addr)
	writeProxyConnect(t, client, "example.com:443")
	select {
	case <-seen:
	case <-time.After(rawIOTimeout):
		t.Fatal("upstream did not receive the CONNECT")
	}

	abortAt := time.Now()
	tcp, ok := client.(*net.TCPConn)
	if !ok {
		t.Fatalf("client connection is %T, want *net.TCPConn", client)
	}
	if err := tcp.SetLinger(0); err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	select {
	case err := <-closed:
		if !isExpectedCloseError(err) {
			t.Fatalf("upstream read after client abort: %v, want closed connection", err)
		}
		if elapsed := time.Since(abortAt); elapsed > 2*time.Second {
			t.Fatalf("upstream closed after %v, want within 2s", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy left the silent upstream open after the client aborted")
	}
}

func TestTunnelTLSBareFINIsAnAbort(t *testing.T) {
	client, conn, peer, upstream := newTunnelTestConnections(t, "tls")
	tunnel := newTunnel(conn, peer, bufio.NewReader(conn), bufio.NewReader(peer), time.Minute)
	done := make(chan struct{})
	go func() { defer close(done); tunnel.run() }()
	_ = upstream.(*tls.Conn).NetConn().Close()
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) || isTimeoutError(err) {
		t.Fatalf("expected reset after TCP FIN without TLS alert, got %v", err)
	}
	waitForDone(t, done)
	if tunnel.reason != "remote_aborted" {
		t.Fatalf("reason %q, want remote_aborted", tunnel.reason)
	}
}

func TestTunnelCutReasons(t *testing.T) {
	for _, reason := range []string{"shutdown", "write_timeout"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, conn, peer, upstream := newTunnelTestConnections(t, "pipe")
				force, cancel := context.WithCancel(t.Context())
				defer cancel()
				tunnel := newTunnel(conn, peer, bufio.NewReader(conn), bufio.NewReader(peer), 200*time.Millisecond)
				tunnel.force = force
				done := make(chan struct{})
				go func() { defer close(done); tunnel.run() }()
				// The upload is blocked on the unread upstream. A download continues
				// to advance the shared idle clock, isolating the write deadline.
				if _, err := client.Write([]byte("held")); err != nil {
					t.Fatal(err)
				}
				if reason == "shutdown" {
					cancel()
				} else {
					go func() { _, _ = io.Copy(io.Discard, client) }()
					go func() {
						for {
							if _, err := upstream.Write([]byte("reply")); err != nil {
								return
							}
							select {
							case <-done:
								return
							case <-time.After(10 * time.Millisecond):
							}
						}
					}()
				}
				select {
				case <-done:
					if tunnel.reason != reason {
						t.Errorf("reason %q, want %s", tunnel.reason, reason)
					}
				case <-time.After(time.Second):
					t.Fatal("tunnel did not reset promptly")
				}
			})
		})
	}
}

func TestTunnelTimeoutDiscardsHeldBytesBeforeDrain(t *testing.T) {
	_, conn, peer, upstream := newTunnelTestConnections(t, "pipe")
	tunnel := newTunnel(conn, peer, bufio.NewReader(conn), bufio.NewReader(peer), time.Second)
	// A write has already tried to deliver the held byte and found no room.
	waiting := make(chan error, 1)
	go func() { _, err := peer.Write([]byte("x")); waiting <- err }()
	tunnel.cut("idle_timeout")
	select {
	case err := <-waiting:
		if !isTimeoutError(err) {
			t.Fatalf("blocked write at cut: %v", err)
		}
	case <-time.After(200 * time.Millisecond):
		_ = upstream.Close()
		t.Fatal("held byte was still waiting for room during the final drain")
	}
}

func TestSetupTimeoutNamesStep(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	for kind, step := range map[string]string{
		"proxy_internal_error":     "obtaining a token",
		"dns_timeout":              "looking up a name",
		"connection_timeout":       "connecting or negotiating TLS",
		"connection_write_timeout": "sending CONNECT",
		"http_response_timeout":    "waiting for the CONNECT response",
	} {
		t.Run(kind, func(t *testing.T) {
			conn := &recordingConn{}
			s := ClientSession{conn: conn}
			s.setupTimeout(ctx, &http.Request{Method: http.MethodConnect}, kind)
			raw := strings.Join(conn.writes, "")
			for _, want := range []string{"HTTP/1.1 504", "error=" + kind, "-tunnel-setup-timeout", step} {
				if !strings.Contains(raw, want) || strings.Contains(raw, "-response-timeout") {
					t.Errorf("setup error missing %q or names the wrong flag: %s", want, raw)
				}
			}
		})
	}
}
