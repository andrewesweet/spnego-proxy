package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type heldLoop struct {
	*loopRun
	ctx    context.Context
	signal context.CancelFunc
	client net.Conn
	t      *tunnel
	u      *loopSetup
	ends   int
	ended  chan struct{}
}

func holdLoop(t *testing.T, cfg Config) *heldLoop {
	t.Helper()
	l, err := newTunnelLoop()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.file.Close() })
	client, conn := tcpPair(t)
	socket, err := takeSocket(conn)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	h := &heldLoop{loopRun: &loopRun{tunnelLoop: l, own: ownWait{never: true}}, client: client, ended: make(chan struct{}, 2)}
	h.ctx, h.signal = context.WithCancel(t.Context())
	t.Cleanup(h.signal)
	if !l.joinClient(h.ctx, socket, &cfg, nil, func() { h.ends++; h.ended <- struct{}{} }) {
		t.Fatal("the loop refused a client")
	}
	h.t = l.shared.value.joined[0]
	h.u = h.t.loop.phase.(*loopSetup)
	return h
}

func tcpPair(t *testing.T) (client net.Conn, conn *net.TCPConn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // one connection is enough
	client = dialRawClient(t, l.Addr().String())
	accepted, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return client, accepted.(*net.TCPConn)
}

func (h *heldLoop) send(t *testing.T, text string) {
	t.Helper()
	if _, err := io.WriteString(h.client, text); err != nil {
		t.Fatal(err)
	}
	waitUnread(t, h.t.halves[0].src.(*loopSocket), len(text))
}

func (h *heldLoop) waitForForced(t *testing.T, n int) {
	t.Helper()
	for end := time.Now().Add(rawIOTimeout); ; time.Sleep(time.Millisecond) {
		got := len(h.shared.lock().forced)
		h.shared.unlock()
		if got == n {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the loop knows of %d contexts, want %d", got, n)
		}
	}
}

func expectNotReached(t *testing.T, reached <-chan struct{}) {
	t.Helper()
	select {
	case <-reached:
		t.Error("the CONNECT went to the upstream proxy")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestLoopEndsAClientOnce(t *testing.T) {
	cfg := defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "tok"})
	force, cancel := context.WithCancel(t.Context())
	cfg.force = force
	h := holdLoop(t, cfg)
	h.signal()
	cancel()
	h.waitForForced(t, 2)
	h.clocks()
	if h.ends != 1 {
		t.Errorf("the client ended %d times", h.ends)
	}
}

func TestLoopSeesAResetBehindTheRequest(t *testing.T) {
	addr, reached, ended := silentProxy(t)
	h := holdLoop(t, defaultTestConfig(addr, &stubTokenProvider{token: "tok"}))
	h.send(t, scriptConnect)
	resetConn(h.client)
	time.Sleep(5 * time.Millisecond)
	h.turn(0)
	if h.ends != 1 {
		t.Error("the set-up goes on without a client")
	}
	select {
	case <-reached:
		waitForDone(t, ended)
	case <-time.After(50 * time.Millisecond):
	}
}

// TUNNEL-17: no request is admitted after the signal.
func TestLoopAdmitsNothingAfterTheSignal(t *testing.T) {
	addr, reached, _ := silentProxy(t)
	h := holdLoop(t, defaultTestConfig(addr, &stubTokenProvider{token: "tok"}))
	h.signal()
	h.send(t, scriptConnect)
	h.turn(0)
	if h.ends != 1 {
		t.Error("the client did not end")
	}
	expectNotReached(t, reached)
}

func TestLoopRefusesALateRequest(t *testing.T) {
	addr, reached, _ := silentProxy(t)
	cfg := defaultTestConfig(addr, &stubTokenProvider{token: "tok"})
	cfg.ReadTimeout = 20 * time.Millisecond
	h := holdLoop(t, cfg)
	time.Sleep(2 * cfg.ReadTimeout)
	h.send(t, scriptConnect)
	h.turn(0)
	expectNotReached(t, reached)
	if n, err := h.client.Read(make([]byte, 1)); n != 0 || err == nil || isTimeoutError(err) {
		t.Errorf("the client got %d bytes, %v", n, err)
	}
}

func longRequests(t *testing.T) (addr string, read chan struct{}, lines chan int) {
	t.Helper()
	read, lines = make(chan struct{}), make(chan int, 10)
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		<-read
		r, n := bufio.NewReader(conn), 0
		for line := ""; line != "\r\n"; n += strings.Count(line, "CONNECT ") {
			var err error
			if line, err = r.ReadString('\n'); err != nil {
				return
			}
		}
		lines <- n
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
	})
	return upstream.Addr(), read, lines
}

func (h *heldLoop) response(t *testing.T) (int, string) {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(h.client), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get(headerProxyStatus)
}

func TestLoopHandsBackAPartOfTheRequest(t *testing.T) {
	addr, read, lines := longRequests(t)
	h := holdLoop(t, defaultTestConfig(addr, &stubTokenProvider{token: strings.Repeat("t", 12<<20)}))
	h.send(t, scriptConnect)
	ep := h.ep
	h.ep = -1
	h.setUp(h.t, h.u, 0, epollIn)
	h.ep = ep
	if u := h.u; !h.t.loop.left() || u.sent || len(u.toSend) == 0 {
		t.Fatal("the test did not stop in the middle of the request")
	}
	close(read)
	if status, _ := h.response(t); status != http.StatusOK {
		t.Errorf("answer %d", status)
	}
	if n := <-lines; n != 1 {
		t.Errorf("%d request lines in one request", n)
	}
}

func TestLoopStopsARequestAtTheLimit(t *testing.T) {
	addr, read, lines := longRequests(t)
	cfg := defaultTestConfig(addr, &stubTokenProvider{token: strings.Repeat("t", 12<<20)})
	cfg.TunnelSetupTimeout = 100 * time.Millisecond
	h := holdLoop(t, cfg)
	h.send(t, scriptConnect)
	h.turn(0)
	if u := h.u; h.t.loop.left() || u.sent {
		t.Fatal("the test did not stop in the middle of the request")
	}
	time.Sleep(cfg.TunnelSetupTimeout)
	close(read)
	time.Sleep(20 * time.Millisecond)
	h.turn(0)
	if status, _ := h.response(t); status != http.StatusGatewayTimeout {
		t.Errorf("answer %d", status)
	}
	select {
	case <-lines:
		t.Error("the whole request went out after the limit")
	case <-time.After(20 * time.Millisecond):
	}
}

type slowGrant struct {
	stubTokenProvider
	takes time.Duration
}

func (p *slowGrant) readyGrant() (tokenGrant, bool) {
	time.Sleep(p.takes)
	return tokenGrant{token: p.token}, true
}

func TestLoopEndsASetupAfterALateToken(t *testing.T) {
	addr, reached, _ := silentProxy(t)
	cfg := defaultTestConfig(addr, &slowGrant{stubTokenProvider{token: "tok"}, 40 * time.Millisecond})
	cfg.TunnelSetupTimeout = 20 * time.Millisecond
	h := holdLoop(t, cfg)
	h.send(t, scriptConnect)
	h.turn(0)
	if status, cause := h.response(t); status != http.StatusGatewayTimeout || !strings.Contains(cause, errorTypeProxyInternalError) {
		t.Errorf("%d, %s", status, cause)
	}
	expectNotReached(t, reached)
}

func TestLoopDialsUntilTheSetupLimit(t *testing.T) {
	cfg := defaultTestConfig(fullListener(t), &stubTokenProvider{token: "tok"})
	cfg.UpstreamTLS.Dialer = NewTCPDialer(0)
	cfg.ReadTimeout, cfg.TunnelSetupTimeout = 50*time.Millisecond, 300*time.Millisecond
	proxy, _, _ := startServeForTest(t, cfg, time.Second)
	client := dialRawClient(t, proxy)
	start := time.Now()
	_, _ = io.WriteString(client, scriptConnect)
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if took := time.Since(start); resp.StatusCode != http.StatusGatewayTimeout || took < cfg.TunnelSetupTimeout*9/10 {
		t.Errorf("%s after %v", resp.Status, took)
	}
}
