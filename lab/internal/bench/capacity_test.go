package bench

import (
	"strings"
	"testing"
)

func TestUndisturbedNeverReportsInterferenceAsFailure(t *testing.T) {
	noWait := func(int) error { return nil }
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
