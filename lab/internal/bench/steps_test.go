package bench

import (
	"errors"
	"math"
	"testing"
	"time"
)

// Each step shows its own CPU, and a busy one is not hidden by the quiet ones.
func TestWatchSteps(t *testing.T) {
	start := time.Now().Add(20 * time.Millisecond)
	// The generator uses half a core, and two in the second step.
	read := func() (cpuUsed, error) {
		at := time.Since(start).Seconds()
		return cpuUsed{gen: at/2 + 1.5*math.Min(math.Max(at-0.1, 0), 0.1), proxy: at}, nil
	}
	steps := []time.Duration{100 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond, time.Hour}
	stop := watchSteps(stepBounds(start, steps), read)
	time.Sleep(500 * time.Millisecond)
	got := stop()
	for i, want := range []struct {
		cores    float64
		measured bool
	}{{0.5, true}, {2, false}, {0.5, true}, {0, false}} {
		if math.Abs(got[i].gen-want.cores) > 0.3 {
			t.Errorf("step %d: %.2f cores, want %.1f", i, got[i].gen, want.cores)
		}
		var row StepRow
		if row.judge(got[i], 2, 2, 1); (row.NotMeasured == "") != want.measured {
			t.Errorf("step %d: %+v, want measured %t", i, row, want.measured)
		}
	}
}

func TestStepWithoutCountersIsNotMeasured(t *testing.T) {
	start, n := time.Now(), 0
	stop := watchSteps(stepBounds(start, []time.Duration{30 * time.Millisecond, 30 * time.Millisecond, 60 * time.Millisecond}), func() (cpuUsed, error) {
		if n++; n == 2 {
			return cpuUsed{}, errors.New("gone")
		}
		return cpuUsed{}, nil
	})
	time.Sleep(200 * time.Millisecond)
	if got := stop(); got[0].ok || got[1].ok || !got[2].ok {
		t.Errorf("one failed reading spoils the steps beside it and no other: %+v", got)
	}
}
