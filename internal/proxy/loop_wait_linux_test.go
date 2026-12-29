package proxy

import (
	"net"
	"syscall"
	"testing"
	"time"
)

// TestLoopWaitDecision checks when a loop waits in its own epoll set.
func TestLoopWaitDecision(t *testing.T) {
	alone := goroutineClients.Swap(0) // tests before this one may have left clients
	defer goroutineClients.Add(alone)
	next := func(w *loopWait, waited bool, n int) bool {
		return w.next(waited, n, new(time.Time))
	}
	if w := (&loopWait{useful: true}); !next(w, false, 1) || !next(w, true, 1) {
		t.Error("no wait after a plain request")
	}
	if w := (&loopWait{}); next(w, false, 1) {
		t.Error("a wait after an event of a tunnel")
	}
	if w := (&loopWait{useful: true, never: true}); next(w, false, 1) {
		t.Error("a wait without the system call")
	}
	begun := time.Now().Add(-loopWaitTotal)
	if w := (&loopWait{useful: true}); w.next(true, 1, &begun) {
		t.Error("the loop keeps its processor for too long")
	}

	goroutineClients.Add(1)
	if w := (&loopWait{useful: true}); next(w, false, 1) {
		t.Error("a wait while a goroutine serves a client")
	}
	goroutineClients.Add(-1)

	w := &loopWait{useful: true}
	for _, want := range []int{1, 3, 7, 15, 31, 63, 63} {
		if next(w, true, 0) {
			t.Fatal("a second wait right after one in vain")
		}
		skipped := 0
		for !next(w, false, 1) {
			skipped++
		}
		if skipped != want {
			t.Fatalf("%d waits left out, want %d", skipped, want)
		}
	}
	next(w, true, 1)
	if next(w, true, 0); w.skip != 1 {
		t.Errorf("%d waits to leave out after a useful one, want 1", w.skip)
	}
}

// TestLoopWaitsWithoutOthers checks that a loop waits by itself only if it is the
// only one.
func TestLoopWaitsWithoutOthers(t *testing.T) {
	alone := goroutineClients.Swap(0)
	defer goroutineClients.Add(alone)
	for n := 1; n <= 3; n++ {
		loops := newTunnelLoops(n)
		if len(loops) != n {
			t.Fatalf("%d loops, want %d", len(loops), n)
		}
		for _, l := range loops {
			l.waiting.useful = true
			if waits := l.waiting.next(false, 1, new(time.Time)); waits != (n == 1) {
				t.Errorf("with %d loops, one waits: %v", n, waits)
			}
			_ = l.file.Close()
		}
	}
}

// TestLoopWaitPoll checks the system call: an event ends the wait, a silent set
// ends it in time, and an error means that no loop tries again.
func TestLoopWaitPoll(t *testing.T) {
	ep, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = syscall.Close(fds[0]), syscall.Close(fds[1]) }()
	if err := syscall.EpollCtl(ep, syscall.EPOLL_CTL_ADD, fds[0], &syscall.EpollEvent{Events: syscall.EPOLLIN, Fd: 7}); err != nil {
		t.Fatal(err)
	}
	var w loopWait
	var events [4]syscall.EpollEvent
	start := time.Now()
	if n := w.poll(ep, events[:]); n != 0 || time.Since(start) < loopWaitOnce/2 && !w.never {
		t.Errorf("%d events of a silent set after %v", n, time.Since(start))
	}
	if w.never {
		t.Skip("this system has no epoll_pwait2")
	}
	if _, err := syscall.Write(fds[1], []byte("x")); err != nil {
		t.Fatal(err)
	}
	n := w.poll(ep, events[:])
	if first := events[0].Fd; n != 1 || first != 7 {
		t.Errorf("%d events, the first with %d, want one with 7", n, first)
	}
	_ = syscall.Close(ep)
	if n := w.poll(ep, events[:]); n != 0 || !w.never {
		t.Errorf("%d events of a closed set, never = %v", n, w.never)
	}
}

// TestGoroutineClientsAreCounted checks that the count goes up for a client in the
// general path and down again when an event loop takes the client over.
func TestGoroutineClientsAreCounted(t *testing.T) {
	before := goroutineClients.Load()
	proxyConn, client := net.Pipe()
	s := newClientSession(t.Context(), proxyConn, Config{})
	inside := int64(-1)
	s.serve(proxyConn, func() { inside = goroutineClients.Load() })
	_ = client.Close()
	if inside <= before || goroutineClients.Load() != before {
		t.Errorf("count %d, then %d, then %d", before, inside, goroutineClients.Load())
	}
}

// TestHandedBackClientIsCounted checks that a client counts from the moment on
// when an event loop leaves it to a goroutine, and not after its end.
func TestHandedBackClientIsCounted(t *testing.T) {
	alone := goroutineClients.Swap(0)
	defer goroutineClients.Add(alone)
	h := holdLoop(t, Config{Upstream: "127.0.0.1:1", ReadTimeout: time.Minute})
	h.handBack(h.t)
	if n := goroutineClients.Load(); n != 1 {
		t.Errorf("count %d after the client was left to a goroutine, want 1", n)
	}
	_ = h.client.Close()
	<-h.ended
	for end := time.Now().Add(5 * time.Second); goroutineClients.Load() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("count %d after the client has gone, want 0", goroutineClients.Load())
		}
	}
}
