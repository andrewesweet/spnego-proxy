package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"syscall"
	"testing"
	"time"
)

func newHeldLoop(t *testing.T) *loopRun {
	t.Helper()
	l, err := newTunnelLoop()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.file.Close() })
	return &loopRun{tunnelLoop: l, own: ownWait{never: true}}
}

func (l *loopRun) holdTunnel(t *testing.T, timeout time.Duration) (client, server net.Conn, tun *tunnel) {
	t.Helper()
	client, inner := tcpPair(t)
	server, peer := tcpPair(t)
	tun = newTunnel(inner, peer, nil, nil, timeout)
	near, err := takeSocket(inner)
	if err != nil {
		t.Fatal(err)
	}
	far, err := takeSocket(peer)
	if err != nil {
		t.Fatal(err)
	}
	if !l.join(tun, near, far, func() {}) {
		t.Fatal("the loop refused a tunnel")
	}
	tun.closeAfter(t)
	return client, server, tun
}

func (t *tunnel) closeAfter(test *testing.T) {
	test.Cleanup(func() {
		for i := range t.halves {
			if !t.loop.left() {
				t.halves[i].drop()
				_ = t.halves[i].src.Close()
			}
		}
	})
}

func waitUnread(t *testing.T, s *loopSocket, want int) {
	t.Helper()
	p := make([]byte, want)
	for end := time.Now().Add(rawIOTimeout); ; time.Sleep(time.Millisecond) {
		n, errno := socketPeek(uintptr(s.fd), p)
		if n >= want {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d bytes wait at the socket, want %d: %v", n, want, errno)
		}
	}
}

func TestLoopBusyTunnelYieldsAndGoesOn(t *testing.T) {
	l := newHeldLoop(t)
	client, server, tun := l.holdTunnel(t, time.Minute)
	buffer := copyBufPool.Get().(*[]byte)
	turn := loopRounds * len(*buffer)
	want := turn + len(*buffer)
	copyBufPool.Put(buffer)
	up := &tun.halves[0]
	up.noPipe = true
	source := up.src.(*loopSocket)
	if errno := socketOption(source.fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, int32(2*want)); errno != 0 { //nolint:gosec // less than 2 MiB
		t.Fatal(errno)
	}
	received := make(chan int64, 1)
	go func() {
		n, _ := io.CopyN(io.Discard, server, int64(want))
		received <- n
	}()
	if _, err := client.Write(make([]byte, want)); err != nil {
		t.Fatal(err)
	}
	waitUnread(t, source, want)
	l.turn(0)
	if up.sent > int64(turn) {
		t.Errorf("one turn moved %d bytes, want at most %d", up.sent, turn)
	}
	for range 100 {
		l.turn(0)
		time.Sleep(time.Millisecond)
	}
	select {
	case n := <-received:
		if n != int64(want) {
			t.Errorf("%d bytes arrived, want %d", n, want)
		}
	case <-time.After(time.Second):
		t.Errorf("the tunnel stands still after %d of %d bytes", up.sent, want)
	}
}

func TestLoopIgnoresTheSecondEventOfAnEndedClient(t *testing.T) {
	answer := make(chan struct{})
	reached := make(chan struct{})
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		close(reached)
		<-answer
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		_, _ = io.Copy(io.Discard, conn)
	})
	h := holdLoop(t, defaultTestConfig(upstream.Addr(), &stubTokenProvider{token: "tok"}))
	h.send(t, scriptConnect)
	h.turn(0)
	waitForDone(t, reached)
	resetConn(h.client)
	socket := h.u.socket
	close(answer)
	waitUnread(t, socket, len("HTTP/1.1 502"))
	h.turn(0)
	time.Sleep(20 * time.Millisecond)
	if len(h.ended) != 1 {
		t.Errorf("the client ended %d times", len(h.ended))
	}
}

func TestLoopTriesOnceMoreBeforeAnIdleEnd(t *testing.T) {
	l := newHeldLoop(t)
	const timeout = 20 * time.Millisecond
	client, server, tun := l.holdTunnel(t, timeout)
	l.turn(0)
	time.Sleep(2 * timeout)
	if _, err := io.WriteString(client, "late to be seen"); err != nil {
		t.Fatal(err)
	}
	waitUnread(t, tun.halves[0].src.(*loopSocket), 1)
	l.clocks()
	if tun.reason != "" {
		t.Errorf("the tunnel ended with %s", tun.reason)
	}
	got := make([]byte, 4)
	_ = server.SetReadDeadline(time.Now().Add(rawIOTimeout))
	if _, err := io.ReadFull(server, got); err != nil || string(got) != "late" {
		t.Errorf("got %q, %v", got, err)
	}
}

func (l *loopRun) holdBlockedWrite(t *testing.T, timeout time.Duration) (server net.Conn, tun *tunnel) {
	t.Helper()
	client, server, tun := l.holdTunnel(t, timeout)
	go func() { _, _ = client.Write(make([]byte, 64<<20)) }()
	for end := time.Now().Add(rawIOTimeout); !tun.halves[0].blocked; l.turn(0) {
		if time.Now().After(end) {
			t.Fatal("the destination still takes everything")
		}
	}
	return server, tun
}

func TestLoopTriesOnceMoreAtTheLimitOfAWrite(t *testing.T) {
	l := newHeldLoop(t)
	const timeout = 50 * time.Millisecond
	server, tun := l.holdBlockedWrite(t, timeout)
	up := &tun.halves[0]
	until := up.blockedUntil
	if _, err := io.CopyN(io.Discard, server, up.sent); err != nil {
		t.Fatal(err)
	}
	before := up.sent
	time.Sleep(time.Until(until) + timeout/5)
	l.look()
	if tun.reason != "" || up.sent == before {
		t.Errorf("the tunnel ended with %q and sent %d bytes although there is room", tun.reason, up.sent-before)
	}
}

func TestLoopNamesTheLimitOfAWrite(t *testing.T) {
	l := newHeldLoop(t)
	_, tun := l.holdBlockedWrite(t, 20*time.Millisecond)
	for end := time.Now().Add(rawIOTimeout); tun.reason == "" && time.Now().Before(end); time.Sleep(time.Millisecond) {
		l.look()
	}
	if tun.reason != "write_timeout" {
		t.Errorf("the tunnel ended with %q", tun.reason)
	}
}

func TestSecondEndLeavesTheSlotOfTheNextTunnel(t *testing.T) {
	l := newHeldLoop(t)
	_, _, first := l.holdTunnel(t, 0)
	for i := range first.halves {
		defer first.halves[i].src.Close() //nolint:errcheck // nothing was sent
	}
	l.forget(first)
	_, _, next := l.holdTunnel(t, 0)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("nobody notices the second end")
			}
		}()
		l.forget(first)
	}()
	if s := &l.shared.value; s.slots[next.loop.slot] != next || len(s.free) != 0 {
		t.Errorf("the slot holds %p and %d are free, want %p and none", s.slots[next.loop.slot], len(s.free), next)
	}
}
