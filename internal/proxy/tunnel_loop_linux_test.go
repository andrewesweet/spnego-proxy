package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
)

// openLoopTunnels opens n tunnels in the event loops. It returns the two outer
// ends of each and a group that is done when all of them are closed and logged.
func openLoopTunnels(t *testing.T, n int, timeout time.Duration, force context.Context) (clients, servers []net.Conn, done *sync.WaitGroup) { //nolint:revive // the context belongs to the tunnels
	t.Helper()
	done = new(sync.WaitGroup)
	for range n {
		client, conn := newTunnelTestTCPPair(t)
		peer, server := newTunnelTestTCPPair(t)
		tunnel := newTunnel(conn, peer, bufio.NewReader(conn), bufio.NewReader(peer), timeout)
		tunnel.force = force
		done.Add(1)
		if !tunnel.joinLoop(done.Done) {
			t.Fatal("no event loop took the tunnel")
		}
		clients, servers = append(clients, client), append(servers, server)
	}
	return clients, servers, done
}

func waitForTunnels(t *testing.T, done *sync.WaitGroup) {
	t.Helper()
	closed := make(chan struct{})
	go func() { done.Wait(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(lingerTimeout + rawIOTimeout): // F of the final drain
		t.Fatal("tunnels are still open")
	}
}

func echoOnce(t *testing.T, from, to net.Conn, text string) {
	t.Helper()
	if _, err := io.WriteString(from, text); err != nil {
		t.Fatal(err)
	}
	_ = to.SetReadDeadline(time.Now().Add(rawIOTimeout))
	got := make([]byte, len(text))
	if _, err := io.ReadFull(to, got); err != nil || string(got) != text {
		t.Fatalf("got %q, %v, want %q", got, err, text)
	}
}

// TestLoopTunnelsShareGoroutines holds the reason for the event loop: an open
// tunnel has no goroutine, before and after it has carried something.
func TestLoopTunnelsShareGoroutines(t *testing.T) {
	const tunnels = 60
	openLoopTunnels(t, 1, time.Minute, nil) // starts the loops
	before := runtime.NumGoroutine()
	clients, servers, done := openLoopTunnels(t, tunnels, time.Minute, nil)
	for i := range clients {
		echoOnce(t, clients[i], servers[i], "up")
		echoOnce(t, servers[i], clients[i], "down")
	}
	if extra := runtime.NumGoroutine() - before; extra > tunnels/2 {
		t.Errorf("%d tunnels have %d goroutines", tunnels, extra)
	}
	for i := range clients {
		_ = clients[i].(*net.TCPConn).CloseWrite()
		_ = servers[i].(*net.TCPConn).CloseWrite()
	}
	waitForTunnels(t, done)
}

// TestLoopStuckTunnelsLeaveOthersAlone checks TUNNEL-12 between tunnels: those
// whose readers take nothing do not hold up another one of the same loop.
func TestLoopStuckTunnelsLeaveOthersAlone(t *testing.T) {
	stuck := 2 * runtime.GOMAXPROCS(0)
	clients, servers, done := openLoopTunnels(t, stuck, 0, nil)
	var senders sync.WaitGroup
	for _, conn := range append(clients, servers...) {
		senders.Go(func() { _, _ = conn.Write(make([]byte, 64<<20)) })
	}
	free, far, freeDone := openLoopTunnels(t, runtime.GOMAXPROCS(0), 0, nil)
	for range 20 {
		for i := range free {
			echoOnce(t, free[i], far[i], "ping")
			echoOnce(t, far[i], free[i], "pong")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, conns := range [][]net.Conn{clients, servers, free, far} {
		for _, conn := range conns {
			resetConn(conn)
		}
	}
	senders.Wait()
	waitForTunnels(t, done)
	waitForTunnels(t, freeDone)
}

// TestLoopUrgentData checks a read that ends before the socket is empty. The
// kernel stops one at the mark of urgent data, so it must be read again.
func TestLoopUrgentData(t *testing.T) {
	clients, servers, done := openLoopTunnels(t, 1, time.Minute, nil)
	raw, err := clients[0].(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var want []byte
	for range 50 {
		var sendErr error
		if err := raw.Write(func(fd uintptr) bool {
			sendErr = syscall.Sendto(int(fd), []byte("a!"), syscall.MSG_OOB, nil)
			return sendErr != syscall.EAGAIN
		}); err != nil || sendErr != nil {
			t.Fatal(err, sendErr)
		}
		if _, err := clients[0].Write([]byte("bc")); err != nil {
			t.Fatal(err)
		}
		want = append(want, "abc"...)
	}
	_ = servers[0].SetReadDeadline(time.Now().Add(rawIOTimeout))
	got := make([]byte, 0, len(want))
	buf := make([]byte, 64)
	for !bytes.HasSuffix(bytes.ReplaceAll(got, []byte("!"), nil), want) && len(got) < 2*len(want) {
		n, err := servers[0].Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	_, _ = clients[0].Close(), servers[0].Close()
	waitForTunnels(t, done)
}

// TestLoopForcedShutdown checks that D resets silent and half-closed tunnels of
// its own server at once, and no others.
func TestLoopForcedShutdown(t *testing.T) {
	force, cancel := context.WithCancel(t.Context())
	defer cancel()
	other, stop := context.WithCancel(t.Context())
	defer stop()
	clients, servers, done := openLoopTunnels(t, 8, time.Minute, force)
	kept, keptFar, keptDone := openLoopTunnels(t, 8, time.Minute, other)
	for i := range clients[:4] {
		_ = clients[i].(*net.TCPConn).CloseWrite()
		if _, err := servers[i].Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("end of the upload: %v", err)
		}
	}
	cancel()
	waitForTunnels(t, done)
	// The first servers have read an end that was passed on before the cut.
	for _, conn := range append(clients, servers[4:]...) {
		_ = conn.SetReadDeadline(time.Now().Add(rawIOTimeout))
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("read after D: %v, want a reset", err)
		}
	}
	for i := range kept {
		echoOnce(t, kept[i], keptFar[i], "still open")
	}
	stop()
	waitForTunnels(t, keptDone)
}

// TestLoopIdleClocks checks that each tunnel has its own idle clock: one that
// moves stays open, and the silent ones beside it are cut at the limit.
func TestLoopIdleClocks(t *testing.T) {
	const timeout = 400 * time.Millisecond
	start := time.Now()
	busy, busyFar, busyDone := openLoopTunnels(t, 4, timeout, nil)
	silent, _, silentDone := openLoopTunnels(t, 8, timeout, nil)
	ended := make(chan time.Duration, 1)
	go func() { silentDone.Wait(); ended <- time.Since(start) }()
	var cut time.Duration
	for time.Since(start) < 3*timeout {
		for i := range busy {
			echoOnce(t, busy[i], busyFar[i], "x")
		}
		select {
		case cut = <-ended:
		case <-time.After(timeout / 8):
		}
	}
	if cut < timeout || cut > 2*timeout {
		t.Errorf("silent tunnels were cut after %v, want %v", cut, timeout)
	}
	for _, conn := range silent {
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("silent tunnel: %v, want a reset", err)
		}
	}
	waitForTunnels(t, busyDone) // nobody moves them any more
}

// TestTunnelWithoutLoop runs the path for a system that refuses an epoll set.
func TestTunnelWithoutLoop(t *testing.T) {
	client, conn := newTunnelTestTCPPair(t)
	peer, server := newTunnelTestTCPPair(t)
	tunnel := newTunnel(conn, peer, bufio.NewReader(conn), bufio.NewReader(peer), time.Minute)
	tunnel.halves[1].agreement = []byte("agreed ")
	done := make(chan struct{})
	go tunnel.serveAlone(func() { close(done) })
	echoOnce(t, client, server, "up")
	agreed := make([]byte, len("agreed "))
	if _, err := io.ReadFull(client, agreed); err != nil || string(agreed) != "agreed " {
		t.Fatalf("got %q, %v", agreed, err)
	}
	echoOnce(t, server, client, "down")
	_, _ = client.Close(), server.Close()
	waitForDone(t, done)
}
