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
)

// SpareProcessors lets the process use no more processors than its load needs,
// and never more than Go would. It returns at once.
func SpareProcessors() {
	if n := runtime.GOMAXPROCS(0); n > 1 {
		processorLimit.Store(int32(n)) //nolint:gosec // a number of processors
		go (&processorPlan{limit: n, using: n}).run()
	}
}

// processorLimit is what the process may use later, or 0 if that is what it uses.
var processorLimit atomic.Int32

// processorPlan decides how many processors to use.
type processorPlan struct {
	limit, using int
	calmSince    time.Time // zero if the load needs all of them
}

func (p *processorPlan) run() {
	followsSystem := os.Getenv("GOMAXPROCS") == ""
	at, cpu := time.Now(), processCPU()
	for wait := processorsLook; ; {
		time.Sleep(wait)
		now, used := time.Now(), processCPU()
		load := float64(used-cpu) / float64(now.Sub(at))
		at, cpu = now, used
		if n := p.next(now, load); n != p.using {
			if n > p.using && followsSystem {
				// Go follows changes of the limits for a container only until
				// somebody sets a number. So look at them here.
				runtime.SetDefaultGOMAXPROCS()
				p.limit = runtime.GOMAXPROCS(0)
				n = min(n, p.limit)
			}
			runtime.GOMAXPROCS(n)
			p.using, p.calmSince = n, time.Time{}
		}
		if wait = processorsLook; load < processorsIdle && p.using == 1 {
			wait = processorsIdleLook
		}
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
