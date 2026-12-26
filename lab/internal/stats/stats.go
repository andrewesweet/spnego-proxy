// Package stats makes paired, block-based comparisons between contestants.
//
// For every pair of contestants and every metric, each block contributes the
// log-ratio log(A/B). The estimator is the median of those log-ratios (the
// median paired ratio on the ratio scale). Its confidence interval comes from
// a bootstrap that resamples whole blocks, never individual requests. Holm
// correction is applied across every metric and every pair in one call.
//
// A verdict follows the pre-registered margin rule:
//
//   - the whole interval is above 1+margin or below 1-margin, and the
//     Holm-adjusted p-value is below alpha: WIN;
//   - the whole interval is inside [1-margin, 1+margin]: EQUIVALENT;
//   - anything else: INCONCLUSIVE.
//
// The p99 margin is wider (25 % by default) because its block-to-block noise
// is wider; the lab raises the margin for a metric, never lowers it.
package stats

import (
	"fmt"
	"hash/fnv"
	"math"
	"math/rand"
	"sort"
)

// Sample is one contestant's measurements in one block. All blocks should
// contain the same contestants; a pair uses only blocks that carry a positive
// value for both sides.
type Sample struct {
	Block      string
	Contestant string
	Metrics    map[string]float64
}

// Verdict is the outcome of the margin rule after multiple-comparison
// correction.
type Verdict string

const (
	WIN          Verdict = "WIN"
	EQUIVALENT   Verdict = "EQUIVALENT"
	INCONCLUSIVE Verdict = "INCONCLUSIVE"
)

// Options controls the comparison. Zero values take the lab defaults.
type Options struct {
	Alpha        float64            // default 0.05
	Resamples    int                // bootstrap replicates, default 5000
	Seed         int64              // deterministic bootstrap seed, default 1
	Margin       float64            // default 0.10
	Margins      map[string]float64 // per-metric margin override, e.g. p99: 0.25
	HigherBetter map[string]bool    // metric polarity; unknown metrics default to true
	MinBlocks    int                // fewer paired blocks -> INCONCLUSIVE, default 2
}

// Result is one pair/metric comparison. Pair is in canonical (sorted) order
// and MedianRatio is Pair[0]/Pair[1].
type Result struct {
	Pair        [2]string
	Metric      string
	Blocks      int
	MedianRatio float64 // exp(median(log(A/B)))
	CILow       float64 // ratio-scale confidence bounds
	CIHigh      float64
	PValue      float64
	HolmP       float64
	Margin      float64
	Verdict     Verdict
	Winner      string // contestant with the better metric when Verdict is WIN
	High        string // contestant with the higher value when Verdict is WIN
}

// Comparison is the complete result of one Compare call.
type Comparison struct {
	Options Options
	Results []Result
}

// Compare evaluates every unordered pair of contestants on every metric. The
// returned order is deterministic: metric name, then pair names.
func Compare(samples []Sample, opts Options) (*Comparison, error) {
	if len(samples) == 0 {
		return nil, fmt.Errorf("stats: no samples")
	}
	if opts.Alpha <= 0 || opts.Alpha >= 1 {
		opts.Alpha = 0.05
	}
	if opts.Resamples <= 0 {
		opts.Resamples = 5000
	}
	if opts.Margin <= 0 {
		opts.Margin = 0.10
	}
	if opts.MinBlocks <= 0 {
		opts.MinBlocks = 2
	}

	// Index: block -> contestant -> metrics.
	byBlock := make(map[string]map[string]map[string]float64)
	contestantSet := make(map[string]bool)
	metricSet := make(map[string]bool)
	for _, s := range samples {
		if s.Contestant == "" || s.Block == "" {
			return nil, fmt.Errorf("stats: sample missing block or contestant")
		}
		contestantSet[s.Contestant] = true
		m := byBlock[s.Block]
		if m == nil {
			m = make(map[string]map[string]float64)
			byBlock[s.Block] = m
		}
		if m[s.Contestant] == nil {
			m[s.Contestant] = make(map[string]float64)
		}
		for k, v := range s.Metrics {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				continue
			}
			m[s.Contestant][k] = v
			metricSet[k] = true
		}
	}
	if len(contestantSet) < 2 {
		// With no pair there is nothing to compare; returning an empty result
		// is more useful to the report than an error.
		return &Comparison{Options: opts}, nil
	}

	contestants := make([]string, 0, len(contestantSet))
	for c := range contestantSet {
		contestants = append(contestants, c)
	}
	sort.Strings(contestants)
	metrics := make([]string, 0, len(metricSet))
	for m := range metricSet {
		metrics = append(metrics, m)
	}
	sort.Strings(metrics)
	blockIDs := make([]string, 0, len(byBlock))
	for b := range byBlock {
		blockIDs = append(blockIDs, b)
	}
	sort.Strings(blockIDs)

	results := make([]Result, 0, len(metrics)*len(contestants)*(len(contestants)-1)/2)
	for _, metric := range metrics {
		margin := opts.Margin
		if m, ok := opts.Margins[metric]; ok && m > 0 {
			margin = m
		}
		for i := 0; i < len(contestants); i++ {
			for j := i + 1; j < len(contestants); j++ {
				a, b := contestants[i], contestants[j]
				var logs []float64
				for _, blk := range blockIDs {
					ma := byBlock[blk][a]
					mb := byBlock[blk][b]
					if ma == nil || mb == nil {
						continue
					}
					va, oka := ma[metric]
					vb, okb := mb[metric]
					if !oka || !okb || va <= 0 || vb <= 0 {
						continue
					}
					logs = append(logs, math.Log(va/vb))
				}
				r := Result{
					Pair:   [2]string{a, b},
					Metric: metric,
					Blocks: len(logs),
					Margin: margin,
				}
				if len(logs) == 0 {
					r.Verdict = INCONCLUSIVE
					r.PValue = 1
					results = append(results, r)
					continue
				}
				medLog := median(logs)
				r.MedianRatio = math.Exp(medLog)
				r.PValue = 1

				if len(logs) >= 2 {
					h := fnv.New64a()
					_, _ = h.Write([]byte(metric + "\x00" + a + "\x00" + b))
					rng := rand.New(rand.NewSource(opts.Seed + int64(h.Sum64())))
					boot := make([]float64, opts.Resamples)
					resampled := make([]float64, len(logs))
					for k := 0; k < opts.Resamples; k++ {
						for t := range resampled {
							resampled[t] = logs[rng.Intn(len(logs))]
						}
						boot[k] = median(resampled)
					}
					sort.Float64s(boot)
					lo := quantileSorted(boot, opts.Alpha/2)
					hi := quantileSorted(boot, 1-opts.Alpha/2)
					r.CILow = math.Exp(lo)
					r.CIHigh = math.Exp(hi)
					below := sort.SearchFloat64s(boot, 0)
					above := len(boot) - below
					p := 2 * math.Min(float64(below+1), float64(above+1)) / float64(len(boot)+1)
					if p > 1 {
						p = 1
					}
					r.PValue = p
				} else {
					// One block cannot estimate uncertainty. Keep the point
					// estimate visible but make the interval degenerate and
					// force INCONCLUSIVE below.
					r.CILow = r.MedianRatio
					r.CIHigh = r.MedianRatio
				}
				results = append(results, r)
			}
		}
	}

	holmAdjust(results)

	for k := range results {
		r := &results[k]
		r.Verdict = INCONCLUSIVE
		if r.Blocks < opts.MinBlocks {
			continue
		}
		highBand := 1 + r.Margin
		lowBand := 1 / highBand // the same band whichever contestant is named first
		var highSide string
		switch {
		case r.CILow > highBand:
			highSide = r.Pair[0]
		case r.CIHigh < lowBand:
			highSide = r.Pair[1]
		}
		if highSide != "" {
			if r.HolmP < opts.Alpha {
				r.Verdict = WIN
				r.High = highSide
				higherBetter, known := opts.HigherBetter[r.Metric]
				if !known {
					higherBetter = true
				}
				other := r.Pair[0]
				if highSide == r.Pair[0] {
					other = r.Pair[1]
				}
				if higherBetter {
					r.Winner = highSide
				} else {
					r.Winner = other
				}
			}
			continue
		}
		if r.CILow >= lowBand && r.CIHigh <= highBand {
			r.Verdict = EQUIVALENT
		}
	}

	return &Comparison{Options: opts, Results: results}, nil
}

// holmAdjust sets HolmP on results in place. All comparisons in the slice are
// one family, so callers must pass every metric and every pair together.
func holmAdjust(results []Result) {
	m := len(results)
	if m == 0 {
		return
	}
	order := make([]int, m)
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		pi, pj := results[order[i]].PValue, results[order[j]].PValue
		if pi != pj {
			return pi < pj
		}
		return order[i] < order[j]
	})
	running := 0.0
	for rank, idx := range order {
		adj := results[idx].PValue * float64(m-rank)
		if adj > 1 {
			adj = 1
		}
		if adj > running {
			running = adj
		}
		results[idx].HolmP = running
	}
}

func median(v []float64) float64 {
	n := len(v)
	if n == 0 {
		return math.NaN()
	}
	cp := append([]float64(nil), v...)
	sort.Float64s(cp)
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

// quantileSorted returns the linear-interpolated q quantile of an ascending
// slice.
func quantileSorted(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return math.NaN()
	}
	if q <= 0 {
		return sorted[0]
	}
	if q >= 1 {
		return sorted[len(sorted)-1]
	}
	pos := q * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	hi := lo + 1
	if hi >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	frac := pos - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}

// Percent returns (ratio-1)*100, useful for reports.
func Percent(ratio float64) float64 { return (ratio - 1) * 100 }
