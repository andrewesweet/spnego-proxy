package proxy

import (
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	processorsBusy     = 0.6
	processorsCalm     = 0.4
	processorsCalmFor  = 500 * time.Millisecond
	processorsLook     = 10 * time.Millisecond
	processorsIdleLook = 100 * time.Millisecond
	processorsIdle     = 0.02

	processorsLimitLook = time.Second
)

// SpareProcessors lets the process use no more processors than its load needs, up to Go's limit.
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

var processorLimit atomic.Int32

type processorPlan struct {
	limit, using int
	calmSince    time.Time

	set func(n int)

	system func() int
	looked time.Time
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

func (p *processorPlan) follow(now time.Time, load float64) {
	n := p.next(now, load)
	// Go stops following container CPU limits once GOMAXPROCS is set; check them here.
	if p.system != nil && (n > p.using || p.using > 1 && now.Sub(p.looked) >= processorsLimitLook) {
		p.looked, p.limit = now, p.system()
		p.using, n = p.limit, min(n, p.limit)
	}
	if n != p.using {
		p.set(n)
		p.using, p.calmSince = n, time.Time{}
	}
}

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

func processCPU() time.Duration {
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil {
		return 0
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}
