package proxy

import (
	"syscall"
	"time"
	"unsafe"
)

// For each event below full load Go's poller makes three system calls: it waits
// for the epoll set of the loop, the loop asks that set, and the poller looks once
// more. Between plain requests the next event is near, so the loop waits for it in
// its own set, with one call.
//
// Meanwhile it holds its processor, and nobody asks Go's poller. So only a loop
// without others waits, not while a goroutine serves a client, and it goes back to
// the poller after ownWaitTotal. A new client may wait for the sum of both times.
const (
	ownWaitOnce  = 200 * time.Microsecond
	ownWaitTotal = time.Millisecond
	ownWaitSkips = 63

	sysEpollPwait2 = 441 // on every architecture
)

type ownWait struct {
	useful bool // the last event was one of a client with plain requests
	never  bool
	missed int
	skip   int // waits to leave out after those in vain
}

// next reports whether the loop waits in its own set after n events. begun is
// when it began to do so, or zero.
func (w *ownWait) next(waited bool, n int, begun *time.Time) bool {
	switch {
	case waited && n == 0:
		w.missed = min(2*w.missed+1, ownWaitSkips)
		w.skip = w.missed
		return false
	case waited:
		w.missed = 0
	}
	if !w.useful || w.never || goroutineClients.Load() > 0 {
		return false
	}
	if w.skip > 0 {
		w.skip--
		return false
	}
	now := time.Now()
	if begun.IsZero() {
		*begun = now
	}
	return now.Sub(*begun) < ownWaitTotal
}

func (w *ownWait) poll(ep int, events []syscall.EpollEvent) int {
	limit := syscall.NsecToTimespec(int64(ownWaitOnce))
	// A raw call keeps the processor. Giving it up and getting it back costs more
	// than the wait.
	n, _, errno := syscall.RawSyscall6(sysEpollPwait2, uintptr(ep),
		uintptr(unsafe.Pointer(&events[0])), uintptr(len(events)), uintptr(unsafe.Pointer(&limit)), 0, 0) //nolint:gosec // both outlive the call
	if errno != 0 {
		w.never = errno != syscall.EINTR // Linux before 5.11 lacks the call
		return 0
	}
	return int(n)
}
