package bench

import (
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// Long enough for the 10 ms steps in which /proc counts CPU.
const peakInterval = 250 * time.Millisecond

func watchPeak(read func() (float64, error), every time.Duration) (stop func() float64) {
	quit := make(chan struct{})
	peak := make(chan float64, 1)
	go func() {
		most := 0.0
		tick := time.NewTicker(every)
		defer tick.Stop()
		used, err := read()
		at := time.Now()
		for over := false; !over; {
			select {
			case <-quit:
				over = true
			case <-tick.C:
			}
			next, nextErr := read()
			now := time.Now()
			if now.Sub(at) < every/2 {
				continue
			}
			if err == nil && nextErr == nil {
				most = max(most, (next-used)/now.Sub(at).Seconds())
			}
			used, err, at = next, nextErr, now
		}
		peak <- most
	}()
	return func() float64 {
		close(quit)
		return <-peak
	}
}

func processCPU(pid int) func() (float64, error) {
	return func() (float64, error) { return env.ProcessCPUSeconds(pid) }
}
