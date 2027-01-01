package load

import (
	"testing"
	"time"
)

func TestOnePauseStaysInItsWindow(t *testing.T) {
	w := newWindows(5 * time.Second)
	w.base = time.Now()
	for i := range 15_000 {
		due := time.Duration(i) * time.Second / 3000
		lat := time.Duration(400+i%100) * time.Microsecond
		if left := 2060*time.Millisecond - due; left > 0 && left < 60*time.Millisecond {
			lat += left
		}
		w.add(w.base.Add(due), lat)
	}
	w.add(w.base.Add(-time.Millisecond), time.Second)
	w.add(w.base.Add(5*time.Second), time.Second)
	got := w.summary()
	if len(got) != 20 {
		t.Fatalf("%d windows", len(got))
	}
	for i, x := range got {
		if x.N != 750 {
			t.Errorf("window %d has %d answers", i, x.N)
		}
		if hit := i == 8; hit != (x.P99 > 20_000) || hit != (x.Over20 > 0) || hit != (x.Over5 > 0) || !hit && x.P99 > 505 {
			t.Errorf("window %d: %+v", i, x)
		}
	}
}

func TestLimitsAreExact(t *testing.T) {
	w := newWindows(TailWindow)
	w.base = time.Now()
	for _, limit := range []time.Duration{5 * time.Millisecond, 20 * time.Millisecond} {
		w.add(w.base, limit)
		w.add(w.base, limit+1)
	}
	if got := w.summary()[0]; got.Over5 != 3 || got.Over20 != 1 {
		t.Errorf("over 5 ms: %d, over 20 ms: %d", got.Over5, got.Over20)
	}
}
