package bench

import (
	"strings"
	"testing"
)

func TestUndisturbedNeverReportsInterferenceAsFailure(t *testing.T) {
	noWait := func() error { return nil }
	run := func(disturbed int) (CapacityTrial, int, error) {
		calls := 0
		tr, _, err := undisturbed(func() (CapacityTrial, Row) {
			calls++
			if calls <= disturbed {
				return CapacityTrial{Discarded: true, Reason: "other processes used 6.0 cores"}, Row{}
			}
			return CapacityTrial{Pass: true}, Row{}
		}, noWait)
		return tr, calls, err
	}

	tr, calls, err := run(maxBlockReruns)
	if err != nil || !tr.Pass || calls != maxBlockReruns+1 {
		t.Fatalf("calm last attempt: pass=%v calls=%d err=%v", tr.Pass, calls, err)
	}
	_, calls, err = run(maxBlockReruns + 1)
	if err == nil || !strings.Contains(err.Error(), "6.0 cores") {
		t.Fatalf("every attempt disturbed: err=%v, want the interference named", err)
	}
	if calls != maxBlockReruns+1 {
		t.Fatalf("calls=%d, want %d", calls, maxBlockReruns+1)
	}
}

func TestWaitQuietNeedsQuietInARow(t *testing.T) {
	for _, tc := range []struct {
		name   string
		probes []bool // the last value repeats
		want   int
	}{
		{"quiet at once", []bool{true}, 3},
		{"a burst starts the count again", []bool{true, true, false, true}, 6},
		{"never quiet", []bool{false}, 10},
	} {
		n := 0
		err := waitQuiet(3, 10, func() (bool, error) {
			q := tc.probes[min(n, len(tc.probes)-1)]
			n++
			return q, nil
		})
		if err != nil || n != tc.want {
			t.Errorf("%s: %d probes, err=%v, want %d", tc.name, n, err, tc.want)
		}
	}
}

func TestOverloadShare(t *testing.T) {
	steps := func(rps ...float64) []StepRow {
		var out []StepRow
		for i, m := range []float64{0.5, 1, 1.5, 2} {
			out = append(out, StepRow{Multiplier: m, GoodputRPS: rps[i]})
		}
		return out
	}
	for _, tc := range []struct {
		steps []StepRow
		want  float64
	}{
		{steps(50, 100, 160, 120), 0.75},
		{steps(50, 100, 150, 200), 1},
		{steps(50, 100, 80, 0), 0},
		{steps(0, 0, 0, 0), 0},
	} {
		if got := overloadShare(tc.steps); got != tc.want {
			t.Errorf("overloadShare(%v) = %g, want %g", tc.steps, got, tc.want)
		}
	}
}
