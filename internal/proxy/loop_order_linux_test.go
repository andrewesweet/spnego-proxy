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

// heldLoop is an event loop that the test drives. So several things can have
// happened before the loop looks.
type heldLoop struct {
	*tunnelLoop
	ctx    context.Context
	signal context.CancelFunc
	client net.Conn
	t      *tunnel
	ends   int // calls of done
	ended  chan struct{}
}

// holdLoop has a new loop take one client.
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
	h := &heldLoop{tunnelLoop: l, client: client, ended: make(chan struct{}, 2)}
	h.ctx, h.signal = context.WithCancel(t.Context())
	t.Cleanup(h.signal)
	if !l.joinClient(h.ctx, socket, &cfg, nil, func() { h.ends++; h.ended <- struct{}{} }) {
		t.Fatal("the loop refused a client")
	}
	h.t = l.joined[0]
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
	time.Sleep(5 * time.Millisecond) // it is in the socket of the loop now
}

// waitForForced waits until the loop knows of n contexts that are done.
func (h *heldLoop) waitForForced(t *testing.T, n int) {
	t.Helper()
	for end := time.Now().Add(rawIOTimeout); ; time.Sleep(time.Millisecond) {
		h.mu.Lock()
		got := len(h.forced)
		h.mu.Unlock()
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

// With -drain-timeout 0 both contexts of a shutdown end at once. A client that
// waits under both of them ends once.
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

// One event can bring the CONNECT and the reset behind it, and none follows.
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
	case <-time.After(50 * time.Millisecond): // it had no time to send the request
	}
}

// TUNNEL-17: no request is admitted after the signal, even if the loop has not
// looked at the signal yet.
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

// A request that comes after -read-timeout is too late, even if the loop finds it
// before it looks at its clocks.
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

// longRequests is an upstream proxy that starts to read when told to. It agrees to
// each whole request and reports how many request lines came with it.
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

// response returns the status and the Proxy-Status of the answer.
func (h *heldLoop) response(t *testing.T) (int, string) {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(h.client), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get(headerProxyStatus)
}

// If epoll does not take the upstream socket, the general path goes on. It must not
// send the request again behind a part of it.
func TestLoopHandsBackAPartOfTheRequest(t *testing.T) {
	addr, read, lines := longRequests(t)
	h := holdLoop(t, defaultTestConfig(addr, &stubTokenProvider{token: strings.Repeat("t", 12<<20)}))
	h.send(t, scriptConnect)
	ep := h.ep
	h.ep = -1 // each epoll_ctl fails
	h.setUp(h.t, 0, epollIn)
	h.ep = ep
	if u := h.t.loop.setup; !h.t.loop.left || u.sent || len(u.out) == 0 {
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

// The rest of a request does not go out after -tunnel-setup-timeout, even if the
// loop finds room for it before it looks at its clocks.
func TestLoopStopsARequestAtTheLimit(t *testing.T) {
	addr, read, lines := longRequests(t)
	cfg := defaultTestConfig(addr, &stubTokenProvider{token: strings.Repeat("t", 12<<20)})
	cfg.TunnelSetupTimeout = 100 * time.Millisecond
	h := holdLoop(t, cfg)
	h.send(t, scriptConnect)
	h.turn(0)
	if u := h.t.loop.setup; h.t.loop.left || u.sent {
		t.Fatal("the test did not stop in the middle of the request")
	}
	time.Sleep(cfg.TunnelSetupTimeout)
	close(read)
	time.Sleep(20 * time.Millisecond) // there is room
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

// slowGrant takes its time for a token that is ready.
type slowGrant struct {
	stubTokenProvider
	takes time.Duration
}

func (p *slowGrant) readyGrant() (tokenGrant, bool) {
	time.Sleep(p.takes)
	return tokenGrant{token: p.token}, true
}

// If the limit passes during the token, the cause is in the proxy, and nothing
// goes to the upstream proxy.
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

// Without -dial-timeout only the limit for the set-up ends a dial, and not the
// one for the request, which is over.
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
