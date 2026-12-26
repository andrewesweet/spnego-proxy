package load

import (
	"math"
	"math/bits"
	"time"
)

// The histogram is log-linear: values below 1024 ns are exact, and above
// that each power of two is split into 128 equal-width sub-buckets. The
// half-width of a bucket relative to its lower bound is at most 1/256
// (0.39 %), comfortably below the lab's 1 % error budget. A quantile is
// reported at its bucket midpoint, so its relative error is below 0.4 % for
// every value >= 1 us.
const (
	histSubBits    = 7
	histSubBuckets = 1 << histSubBits
	histLinearMax  = 1 << 10
	histMaxBits    = 62
	histBuckets    = histLinearMax + (histMaxBits-10)*histSubBuckets
)

// Histogram counts durations in nanoseconds with bounded relative error. It
// is not safe for concurrent use; each worker keeps one and merges at the end.
type Histogram struct {
	counts [histBuckets]uint64
	Count  uint64
	Min    uint64
	Max    uint64
	sumNS  float64
}

// Add records d. Negative durations are clamped to zero.
func (h *Histogram) Add(d time.Duration) {
	var ns uint64
	if d > 0 {
		ns = uint64(d)
	}
	idx := histBucketOf(ns)
	h.counts[idx]++
	h.Count++
	if h.Count == 1 || ns < h.Min {
		h.Min = ns
	}
	if ns > h.Max {
		h.Max = ns
	}
	h.sumNS += float64(ns)
}

// Merge adds all observations from o into h.
func (h *Histogram) Merge(o *Histogram) {
	if o == nil || o.Count == 0 {
		return
	}
	if h.Count == 0 || o.Min < h.Min {
		h.Min = o.Min
	}
	if o.Max > h.Max {
		h.Max = o.Max
	}
	h.Count += o.Count
	h.sumNS += o.sumNS
	for i := range o.counts {
		h.counts[i] += o.counts[i]
	}
}

func histBucketOf(v uint64) int {
	if v < histLinearMax {
		return int(v)
	}
	b := bits.Len64(v) - 1
	if b >= histMaxBits {
		return histBuckets - 1
	}
	shift := b - histSubBits
	sub := int((v - (uint64(1) << b)) >> shift)
	if sub >= histSubBuckets {
		sub = histSubBuckets - 1
	}
	return histLinearMax + (b-10)*histSubBuckets + sub
}

func histBucketValue(idx int) uint64 {
	if idx < histLinearMax {
		return uint64(idx)
	}
	x := idx - histLinearMax
	b := 10 + x/histSubBuckets
	sub := x % histSubBuckets
	if b >= histMaxBits {
		return math.MaxInt64
	}
	shift := b - histSubBits
	low := (uint64(1) << b) + (uint64(sub) << shift)
	step := uint64(1) << shift
	return low + step/2
}

// Quantile returns the q-quantile (0 <= q <= 1), or 0 when empty. For an
// empty histogram it returns 0. Values are rounded to bucket midpoints.
func (h *Histogram) Quantile(q float64) time.Duration {
	if h == nil || h.Count == 0 {
		return 0
	}
	if q <= 0 {
		return time.Duration(h.Min)
	}
	if q >= 1 {
		return time.Duration(h.Max)
	}
	rank := uint64(math.Ceil(q * float64(h.Count)))
	if rank < 1 {
		rank = 1
	}
	var cum uint64
	for i, c := range h.counts {
		if c == 0 {
			continue
		}
		cum += c
		if cum >= rank {
			return time.Duration(histBucketValue(i))
		}
	}
	return time.Duration(h.Max)
}

// LatencySummary is the JSON-friendly form of a histogram's quantiles, in
// milliseconds.
type LatencySummary struct {
	Count  int64   `json:"count"`
	MinMs  float64 `json:"min_ms"`
	P50Ms  float64 `json:"p50_ms"`
	P90Ms  float64 `json:"p90_ms"`
	P99Ms  float64 `json:"p99_ms"`
	P999Ms float64 `json:"p99_9_ms"`
	MaxMs  float64 `json:"max_ms"`
	MeanMs float64 `json:"mean_ms"`
}

// Summary converts the histogram quantiles to milliseconds.
func (h *Histogram) Summary() LatencySummary {
	if h == nil || h.Count == 0 {
		return LatencySummary{}
	}
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	return LatencySummary{
		Count:  int64(h.Count),
		MinMs:  ms(time.Duration(h.Min)),
		P50Ms:  ms(h.Quantile(0.50)),
		P90Ms:  ms(h.Quantile(0.90)),
		P99Ms:  ms(h.Quantile(0.99)),
		P999Ms: ms(h.Quantile(0.999)),
		MaxMs:  ms(time.Duration(h.Max)),
		MeanMs: h.sumNS / float64(h.Count) / 1e6,
	}
}
