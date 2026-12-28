package proxy

import (
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
)

// With a second processor Go spreads work that one could do. Each request then
// wakes another thread, which looks for more work before it sleeps again, and
// the memory of a connection moves from one core to the other. So the process
// uses one processor while that is enough, and more as soon as it is not.
const (
	processorsBusy     = 0.6 // share of the processors in use that asks for more
	processorsCalm     = 0.4 // share of half of them that lets the other half go
	processorsCalmFor  = 500 * time.Millisecond
	processorsLook     = 10 * time.Millisecond
	processorsIdleLook = 100 * time.Millisecond // while the process does next to nothing
	processorsIdle     = 0.02

	// How often to look at the limit of the system, which can change.
	processorsLimitLook = time.Second
)

// SpareProcessors lets the process use no more processors than its load needs,
// and never more than Go would. It returns at once.
func SpareProcessors() {
	if n := runtime.GOMAXPROCS(0); n > 1 {
		processorLimit.Store(int32(n)) //nolint:gosec // a number of processors
		p := &processorPlan{limit: n, using: n, looked: time.Now(), set: func(n int) { runtime.GOMAXPROCS(n) }}
		if os.Getenv("GOMAXPROCS") == "" {
			p.system = func() int {
				runtime.SetDefaultGOMAXPROCS()
				return runtime.GOMAXPROCS(0)
			}
		}
		go p.run()
	}
}

// processorLimit is what the process may use later, or 0 if that is what it uses.
var processorLimit atomic.Int32

// processorPlan decides how many processors to use.
type processorPlan struct {
	limit, using int
	calmSince    time.Time // zero if the load needs all of them

	set func(n int)

	// system makes the process use what Go would use and returns that number. It
	// is nil if the user has set one.
	system func() int
	looked time.Time // when system was last called
}

func (p *processorPlan) run() {
	at, cpu := time.Now(), processCPU()
	for wait := processorsLook; ; {
		time.Sleep(wait)
		now, used := time.Now(), processCPU()
		load := float64(used-cpu) / float64(now.Sub(at))
		at, cpu = now, used
		p.follow(now, load)
		if wait = processorsLook; load < processorsIdle && p.using == 1 {
			wait = processorsIdleLook
		}
	}
}

// follow sets the number of processors for a load.
func (p *processorPlan) follow(now time.Time, load float64) {
	n := p.next(now, load)
	// Go follows changes of the limits for a container only until somebody sets a
	// number. So look at them here. One processor is never too many, and there is
	// a look before there are more.
	if p.system != nil && (n > p.using || p.using > 1 && now.Sub(p.looked) >= processorsLimitLook) {
		p.looked, p.limit = now, p.system()
		p.using, n = p.limit, min(n, p.limit)
	}
	if n != p.using {
		p.set(n)
		p.using, p.calmSince = n, time.Time{}
	}
}

// next returns the number for a load, which is the number of processors that
// were busy since the last look.
func (p *processorPlan) next(now time.Time, load float64) int {
	if load >= processorsBusy*float64(p.using) {
		p.calmSince = time.Time{}
		return min(2*p.using, p.limit)
	}
	half := (p.using + 1) / 2
	if half == p.using || load >= processorsCalm*float64(half) {
		p.calmSince = time.Time{}
		return p.using
	}
	if p.calmSince.IsZero() {
		p.calmSince = now
	}
	if now.Sub(p.calmSince) < processorsCalmFor {
		return p.using
	}
	return half
}

// processCPU returns the processor time of the process so far.
func processCPU() time.Duration {
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil {
		return 0
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}
