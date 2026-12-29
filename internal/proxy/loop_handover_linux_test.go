package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync"
	"syscall"
	"testing"
	"time"
)

func answeringProxy(t *testing.T, answer string) string {
	t.Helper()
	return startRawTCPServer(t, func(conn net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		_, _ = io.WriteString(conn, answer)
		_, _ = io.Copy(io.Discard, conn)
	}).Addr()
}

func TestLoopRefusesAnAnswerBehindTheLimit(t *testing.T) {
	const agreement = "HTTP/1.1 200 OK\r\n\r\n"
	cfg := defaultTestConfig(answeringProxy(t, agreement), &stubTokenProvider{token: "tok"})
	cfg.TunnelSetupTimeout = 60 * time.Millisecond
	h := holdLoop(t, cfg)
	h.send(t, scriptConnect)
	h.turn(0)
	waitUnread(t, h.t.loop.setup.socket, len(agreement))
	time.Sleep(cfg.TunnelSetupTimeout)
	h.turn(0)
	if status, _ := h.response(t); status != http.StatusGatewayTimeout {
		t.Errorf("answer %d", status)
	}
}

func TestLoopDoesNotWaitForServe(t *testing.T) {
	addr, reached, _ := silentProxy(t)
	cfg := defaultTestConfig(addr, &stubTokenProvider{token: "tok"})
	cfg.tunnels = new(sync.RWMutex)
	h := holdLoop(t, cfg)
	h.send(t, scriptConnect)
	cfg.tunnels.Lock()
	turned := make(chan struct{})
	go func() { h.turn(0); close(turned) }()
	select {
	case <-turned:
	case <-time.After(time.Second):
		t.Error("the loop waits")
	}
	cfg.tunnels.Unlock()
	<-turned
	if len(h.ended) != 1 {
		t.Error("the client did not end")
	}
	expectNotReached(t, reached)
}

func (l *tunnelLoop) expectNoEvent(t *testing.T) {
	t.Helper()
	for end := time.Now().Add(20 * time.Millisecond); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if n := l.poll(); n > 0 {
			t.Fatalf("epoll still reports %d events", n)
		}
	}
}

func TestLoopForgetsASocketThatItHandsBack(t *testing.T) {
	t.Run("a client without a tunnel", func(t *testing.T) {
		upstream := answeringProxy(t, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 9\r\n\r\nrefused")
		h := holdLoop(t, defaultTestConfig(upstream, &stubTokenProvider{token: "tok"}))
		h.send(t, scriptConnect)
		h.turn(0)
		waitUnread(t, h.t.loop.setup.socket, 1)
		h.turn(0)
		if status, _ := h.response(t); status != http.StatusBadGateway {
			t.Fatalf("answer %d", status)
		}
		_ = closeWrite(h.client)
		h.expectNoEvent(t)
	})
	t.Run("a client with requests", func(t *testing.T) {
		l := newHeldLoop(t)
		r := l.holdRelay(t, time.Minute)
		r.request(t, "BREW http://a.example/ HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n")
		l.turn(0)
		if !r.t.loop.left {
			t.Fatal("the loop keeps a request that is not plain")
		}
		_ = closeWrite(r.client)
		l.expectNoEvent(t)
	})
}

type heldRelay struct {
	t      *tunnel
	s      *ClientSession
	client net.Conn
	server net.Conn
	done   chan struct{}
}

func (l *tunnelLoop) holdRelay(t *testing.T, readTimeout time.Duration) *heldRelay {
	t.Helper()
	client, near := tcpPair(t)
	server, far := tcpPair(t)
	cfg := defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "tok"})
	cfg.ReadTimeout, cfg.loopAfter = readTimeout, loopAfterRequests
	s := newClientSession(t.Context(), near, cfg)
	s.proxyConn = newResponseConn(newDirectConn(far), cfg.ResponseTimeout)
	s.upstreamReader = newHeadReader(s.proxyConn)
	s.plain = loopAfterRequests
	if !s.joinsLoop() {
		t.Fatal("the client cannot join a loop")
	}
	h := &heldRelay{t: s.tunnel, s: s, client: client, server: server, done: make(chan struct{})}
	h.t.loop.slot, h.t.loop.done = l.takeSlot(h.t), func() { close(h.done) }
	for side := range h.t.halves {
		h.t.loop.fds[side] = h.t.halves[side].src.(*loopSocket).number()
		if err := l.control(syscall.EPOLL_CTL_ADD, h.t, side, epollIn); err != nil {
			t.Fatal(err)
		}
	}
	l.await(h.t, time.Now(), readTimeout)
	h.t.closeAfter(t)
	return h
}

func (h *heldRelay) request(t *testing.T, text string) {
	t.Helper()
	if _, err := io.WriteString(h.client, text); err != nil {
		t.Fatal(err)
	}
	if !h.t.loop.left {
		waitUnread(t, h.t.halves[0].src.(*loopSocket), len(text))
	}
}

func TestLoopTakesARequestThatWasInTime(t *testing.T) {
	const limit = 20 * time.Millisecond
	l := newHeldLoop(t)
	r := l.holdRelay(t, limit)
	r.request(t, plainRequest)
	time.Sleep(2 * limit)
	l.expireRelays()
	if r.t.loop.left || !r.t.loop.relay.busy() {
		t.Error("the request came to nothing")
	}
}

func TestLoopTakesARestlessClientLater(t *testing.T) {
	for _, c := range []struct{ served, before, after int }{
		{0, loopAfterRequests, 2 * loopAfterRequests},
		{0, loopAfterMost, loopAfterMost},
		{4*loopAfterRequests - 1, 64, 128},
		{4 * loopAfterRequests, 64, loopAfterRequests},
	} {
		l := newHeldLoop(t)
		r := l.holdRelay(t, time.Minute)
		r.s.loopAfter, r.t.loop.relay.served = c.before, c.served
		_, _ = r.server.Close(), closeWrite(r.client)
		l.returnRelay(r.t)
		waitForDone(t, r.done)
		if r.s.loopAfter != c.after {
			t.Errorf("after %d requests in the loop %d became %d, want %d", c.served, c.before, r.s.loopAfter, c.after)
		}
	}
}

func TestClosingLineComesBeforeTheEndOfServe(t *testing.T) {
	line := holdClosingLine(t, "group.example:443")
	log := newClosingLog()
	client, server := tcpPair(t)
	defer server.Close() //nolint:errcheck // nothing was sent
	tun := newTunnel(client, server, nil, nil, 0)
	tun.target = line.target
	tun.group = new(sync.RWMutex)
	tun.group.RLock()
	group := tun.group
	done := make(chan struct{})
	tun.loop.done = func() { close(done) }
	added := time.Now()
	log.add(tun)
	waitForDone(t, line.reached)
	if time.Since(added) < closingLogDelay {
		t.Error("the line did not wait for others")
	}
	if group.TryLock() {
		t.Error("Serve can return without the line")
	}
	close(line.open)
	waitForDone(t, done)
	if !group.TryLock() {
		t.Error("the tunnel stays in the group")
	}
	close(log.wake)
}

func TestLoopCountsARequestFromTheStartOfItsWait(t *testing.T) {
	l := newHeldLoop(t)
	r := l.holdRelay(t, time.Minute)
	l.await(r.t, time.Now().Add(50*time.Millisecond-time.Minute), time.Minute)
	r.request(t, plainRequest[:20])
	l.turn(0)
	_ = r.client.SetReadDeadline(time.Now().Add(rawIOTimeout))
	resp, err := http.ReadResponse(bufio.NewReader(r.client), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestTimeout {
		t.Errorf("answer %d", resp.StatusCode)
	}
}
