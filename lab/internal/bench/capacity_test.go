package bench

import (
	"strings"
	"testing"
	"time"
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
		if got, ok := overloadShare(tc.steps); got != tc.want || !ok {
			t.Errorf("overloadShare(%v) = %g, want %g", tc.steps, got, tc.want)
		}
	}
	busy := steps(50, 100, 160, 120)
	busy[2].NotMeasured = "x"
	if got, ok := overloadShare(busy); ok {
		t.Errorf("a share of %g without the best step", got)
	}
}

func TestSearchCapacityNeedsConfirmedRateAndDoubleUpperFail(t *testing.T) {
	const limit = 1550.0
	capDur, confirmDur := time.Millisecond, 2*time.Millisecond
	fullPass := map[float64]int{}
	fullFail := map[float64]int{}
	probe := func(rate float64, dur time.Duration, label string) (CapacityTrial, error) {
		pass := rate <= limit
		if dur == confirmDur {
			if pass {
				fullPass[rate]++
			} else {
				fullFail[rate]++
			}
		}
		return CapacityTrial{Pass: pass, Rate: rate}, nil
	}
	got, err := searchCapacity(probe, 2000, 64000, capDur, confirmDur)
	if err != nil {
		t.Fatal(err)
	}
	if got <= 0 || got > limit {
		t.Fatalf("capacity = %g, limit %g", got, limit)
	}
	if fullPass[got] == 0 {
		t.Fatalf("returned rate %g was never confirmed", got)
	}
	upperOK := false
	for rate, n := range fullFail {
		if rate > got && rate <= got*1.1+1e-9 && n >= 2 {
			upperOK = true
		}
	}
	if !upperOK {
		t.Fatalf("no upper rate within 10%% above %g failed twice: %v", got, fullFail)
	}
}

func TestSearchCapacitySearchesUpAfterConfirmFailure(t *testing.T) {
	const limit = 1050.0
	capDur, confirmDur := time.Millisecond, 2*time.Millisecond
	failedOnce := false
	confirmed := map[float64]bool{}
	probe := func(rate float64, dur time.Duration, label string) (CapacityTrial, error) {
		pass := rate <= limit
		if dur == confirmDur {
			if pass {
				confirmed[rate] = true
			}
			if !failedOnce && rate >= 1000 {
				failedOnce = true
				pass = false
			}
		}
		return CapacityTrial{Pass: pass, Rate: rate}, nil
	}
	got, err := searchCapacity(probe, 2000, 64000, capDur, confirmDur)
	if err != nil {
		t.Fatal(err)
	}
	if got <= 1000 {
		t.Fatalf("capacity = %g, did not search up after stepping down", got)
	}
	if !confirmed[got] {
		t.Fatalf("capacity %g was not confirmed", got)
	}
}
