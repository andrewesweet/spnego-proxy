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
