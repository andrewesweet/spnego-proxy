package bench

import (
	"math"
	"sync/atomic"
	"testing"
	"time"
)

// A helper that is busy for a moment must show it, whatever its average.
func TestWatchPeak(t *testing.T) {
	start := time.Now()
	var reads atomic.Int64
	// Two cores from 100 to 200 ms and nothing else.
	used := func() (float64, error) {
		reads.Add(1)
		at := time.Since(start).Seconds()
		return 2 * math.Min(math.Max(at-0.1, 0), 0.1), nil
	}
	stop := watchPeak(used, 20*time.Millisecond)
	time.Sleep(400 * time.Millisecond)
	if peak := stop(); peak < 1.5 || peak > 2.5 {
		t.Fatalf("peak %.2f cores after %d readings, want 2", peak, reads.Load())
	}
}
