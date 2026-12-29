package proxy

import (
	"syscall"
	"time"
	"unsafe"
)

// A loop that lets Go's poller wait for it makes three system calls for each
// event below full load: the poller waits for the epoll set of the loop, the loop
// asks that set, and the poller looks once more before it waits again. Between
// plain requests the next event is most often near, so the loop first waits for it
// in its own set, with one call.
//
// Meanwhile it keeps its processor from the goroutines, and nobody may ask Go's
// poller for events. So only a loop without others waits: at a low load all loops
// share one processor (see processorPlan), and with more in use the events of
// another loop could be seen late. The loop does not wait while a goroutine serves
// a client either, and it begins no wait after loopWaitTotal. A new client may have
// to wait for the sum of both times.
const (
	loopWaitOnce  = 100 * time.Microsecond
	loopWaitTotal = 200 * time.Microsecond

	// loopWaitSkips is the most waits that are left out after waits in vain.
	loopWaitSkips = 63

	sysEpollPwait2 = 441 // on every architecture
)

// loopWait decides when a loop waits by itself.
type loopWait struct {
	useful bool // the last event was one of a client with plain requests
	never  bool // there are other loops, or the system does not have the call
	missed int  // waits left out after the last one in vain
	skip   int  // waits still to leave out
}

// next reports whether the loop waits by itself after it has served n events, for
// which it has waited or not. begun is when it began to do so, or zero.
func (w *loopWait) next(waited bool, n int, begun *time.Time) bool {
	switch {
	case waited && n == 0:
		w.missed = min(2*w.missed+1, loopWaitSkips)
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
	return now.Sub(*begun) < loopWaitTotal
}

// poll waits for events of the epoll set ep.
func (w *loopWait) poll(ep int, events []syscall.EpollEvent) int {
	limit := syscall.NsecToTimespec(int64(loopWaitOnce))
	// A raw call keeps the processor. Giving it up and getting it back costs more
	// than the wait.
	n, _, errno := syscall.RawSyscall6(sysEpollPwait2, uintptr(ep),
		uintptr(unsafe.Pointer(&events[0])), uintptr(len(events)), uintptr(unsafe.Pointer(&limit)), 0, 0) //nolint:gosec // both outlive the call
	if errno != 0 {
		// A signal ends the wait. Any other error stays.
		w.never = errno != syscall.EINTR
		return 0
	}
	return int(n)
}
