package contract

import (
	"testing"
	"time"
)

func TestReadyFamilies(t *testing.T) {
	start := time.Now()
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	for _, tc := range []struct {
		name     string
		accepted []time.Time
		want     string
	}{
		{"one slow connection", []time.Time{at(55)}, VerdictPass},
		{"two before floor", []time.Time{at(2), at(10).Add(-time.Nanosecond)}, VerdictFail},
		{"delivery reversed", []time.Time{at(7), at(2)}, VerdictFail},
		{"at floor", []time.Time{at(10), at(2)}, VerdictNotMeasured},
		{"paused before both accepts", []time.Time{at(50), at(51)}, VerdictNotMeasured},
		{"one before admission", []time.Time{at(-1)}, VerdictNotMeasured},
		{"before admission", []time.Time{at(-1), at(2)}, VerdictNotMeasured},
		{"no observation", nil, VerdictNotMeasured},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := repeat(t.Context(), func() (time.Duration, error) {
				return 0, judgeReadyFamilies(start, tc.accepted)
			})
			if res.Verdict != tc.want {
				t.Fatalf("got %+v, want %s", res, tc.want)
			}
		})
	}
}
