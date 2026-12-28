package bench

import (
	"errors"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// cpuUsed is the CPU time in seconds that each process has used so far.
type cpuUsed struct{ gen, proxy, up float64 }

// stepCPU is what the processes used in one step, in cores. ok is false if a counter
// could not be read.
type stepCPU struct {
	cpuUsed
	ok bool
}

// watchSteps reads the counters at each of the bounds, and returns the cores that were
// used between them. stop ends it early, and then the rest of the steps is not ok.
func watchSteps(bounds []time.Time, read func() (cpuUsed, error)) (stop func() []stepCPU) {
	quit, done := make(chan struct{}), make(chan struct{})
	steps := make([]stepCPU, len(bounds)-1)
	go func() {
		defer close(done)
		var used cpuUsed
		var at time.Time
		for i, bound := range bounds {
			select {
			case <-quit:
				return
			case <-time.After(time.Until(bound)):
			}
			next, err := read()
			now := time.Now()
			if wall := now.Sub(at).Seconds(); !at.IsZero() && err == nil {
				steps[i-1] = stepCPU{cpuUsed{(next.gen - used.gen) / wall, (next.proxy - used.proxy) / wall, (next.up - used.up) / wall}, true}
			}
			if used, at = next, now; err != nil {
				at = time.Time{}
			}
		}
	}()
	return func() []stepCPU {
		close(quit)
		<-done
		return steps
	}
}

// stepBounds are the start and the ends of the steps. The last one is a little early,
// because the generator ends soon after it.
func stepBounds(start time.Time, steps []time.Duration) []time.Time {
	bounds := []time.Time{start}
	for _, d := range steps {
		start = start.Add(d)
		bounds = append(bounds, start)
	}
	bounds[len(steps)] = start.Add(-20 * time.Millisecond)
	return bounds
}

func (r *runner) cpuReader(proxy *env.Proxy) func() (cpuUsed, error) {
	gen, up := processCPU(r.genPID), processCPU(r.up.cmd.Process.Pid)
	return func() (cpuUsed, error) {
		g, err1 := gen()
		u, err2 := up()
		p, err3 := proxy.CPU()
		return cpuUsed{gen: g, proxy: p.Seconds(), up: u}, errors.Join(err1, err2, err3)
	}
}

// judge fills in the CPU of a step. A step in which the generator had too
// little left shows the generator and not the proxy. An average over the whole run hides
// that, because more than half of the run is at half load.
func (s *StepRow) judge(cpu stepCPU, genCPUs, upCPUs, budget int) {
	if !cpu.ok {
		s.NotMeasured = "the CPU counters could not be read"
		return
	}
	s.GenCPUShare = cpu.gen / float64(genCPUs)
	s.UpstreamShare = cpu.up / float64(upCPUs)
	s.ProxyCPUShare = cpu.proxy / float64(budget)
	if s.GenCPUShare > helperLimit {
		s.NotMeasured = "the generator used more than 70 % of its CPUs"
	}
}
