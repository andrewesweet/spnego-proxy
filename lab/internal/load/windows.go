package load

import (
	"sync/atomic"
	"time"
)

// TailWindow is the length of the pieces of a run whose percentiles are kept one by one.
const TailWindow = 250 * time.Millisecond

// Window has the answers to what was due in one piece of a run. The times are in microseconds.
type Window struct {
	N      int64   `json:"n"`
	P50    float64 `json:"p50"`
	P90    float64 `json:"p90"`
	P99    float64 `json:"p99"`
	Max    float64 `json:"max"`
	Over5  int64   `json:"over5,omitempty"`
	Over20 int64   `json:"over20,omitempty"`
}

type windows struct {
	base   time.Time
	counts [][histBuckets]atomic.Uint32
}

// newWindows writes to its memory once, so that no page of it is missing during the load.
func newWindows(length time.Duration) *windows {
	w := &windows{counts: make([][histBuckets]atomic.Uint32, int((length+TailWindow-1)/TailWindow))}
	for i := range w.counts {
		for j := range w.counts[i] {
			w.counts[i][j].Store(0)
		}
	}
	return w
}

func (w *windows) add(due time.Time, lat time.Duration) {
	if w == nil || due.Before(w.base) {
		return
	}
	if i := int(due.Sub(w.base) / TailWindow); i < len(w.counts) {
		w.counts[i][histBucketOf(uint64(max(0, lat)))].Add(1)
	}
}

func (w *windows) summary() []Window {
	if w == nil {
		return nil
	}
	out := make([]Window, len(w.counts))
	h := new(Histogram)
	for i := range w.counts {
		*h = Histogram{}
		for j := range w.counts[i] {
			n := uint64(w.counts[i][j].Load())
			if n == 0 {
				continue
			}
			v := histBucketValue(j)
			h.counts[j], h.Count, h.Max = n, h.Count+n, v
			if v >= uint64(5*time.Millisecond) {
				out[i].Over5 += int64(n)
			}
			if v >= uint64(20*time.Millisecond) {
				out[i].Over20 += int64(n)
			}
		}
		us := func(q float64) float64 { return float64(h.Quantile(q)) / float64(time.Microsecond) }
		out[i].N, out[i].P50, out[i].P90, out[i].P99, out[i].Max = int64(h.Count), us(0.5), us(0.9), us(0.99), us(1)
	}
	return out
}
