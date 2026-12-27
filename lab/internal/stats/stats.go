// Package stats makes paired, block-based comparisons between contestants.
//
// For every pair of contestants and every metric, each block contributes the
// log-ratio log(A/B). The estimator is the median of those log-ratios (the
// median paired ratio on the ratio scale). Its confidence interval comes from
// a bootstrap that resamples whole blocks, never individual requests. The
// p-value is that of the exact Wilcoxon signed-rank test on the same log-ratios.
// Holm correction covers every pair and, by default, every metric in one call.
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
	"cmp"
	"fmt"
	"hash/fnv"
	"math"
	"math/rand"
	"slices"
	"sort"
)

// Sample is one contestant's measurements in one block. All blocks should
// contain the same contestants; a pair uses only blocks that carry a value for
// both sides. Zero is a value: a proxy that delivers nothing must lose.
type Sample struct {
	Block      string
	Group      string // only match observations from the same attempt and mask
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
	Alpha        float64             // default 0.05
	Resamples    int                 // bootstrap replicates, default 5000
	Seed         int64               // deterministic bootstrap seed, default 1
	Margin       float64             // default 0.10
	Margins      map[string]float64  // per-metric margin override, e.g. p99: 0.25
	HigherBetter map[string]bool     // metric polarity; unknown metrics default to true
	MinBlocks    int                 // fewer paired blocks -> INCONCLUSIVE, default 2
	Plan         map[string][]string // expected block IDs per metric, including any lost entirely
	NamedMetrics []string            // Holm family, empty for all
	Pairs        [][2]string         // the pairs named in advance; empty compares all
}

// Result is one pair/metric comparison. Pair is in canonical (sorted) order
// and MedianRatio is Pair[0]/Pair[1].
type Result struct {
	Pair        [2]string
	Metric      string
	Blocks      int
	Expected    int      // planned blocks, zero when unspecified
	Missing     []string // block identifiers and missing sides
	MedianRatio float64  // exp(median(log(A/B)))
	CILow       float64  // ratio-scale confidence bounds
	CIHigh      float64
	PValue      float64
	HolmP       float64 // NaN outside the named family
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
	type observation struct {
		value float64
		group string
	}
	byBlock := make(map[string]map[string]map[string]observation)
	contestantSet := make(map[string]bool)
	metricSet := make(map[string]bool)
	for metric := range opts.Plan {
		metricSet[metric] = true
	}
	for _, s := range samples {
		if s.Contestant == "" || s.Block == "" {
			return nil, fmt.Errorf("stats: sample missing block or contestant")
		}
		contestantSet[s.Contestant] = true
		m := byBlock[s.Block]
		if m == nil {
			m = make(map[string]map[string]observation)
			byBlock[s.Block] = m
		}
		if m[s.Contestant] == nil {
			m[s.Contestant] = make(map[string]observation)
		}
		for k, v := range s.Metrics {
			if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
				continue
			}
			m[s.Contestant][k] = observation{v, s.Group}
			metricSet[k] = true
		}
	}
	named := make(map[string]bool)
	for _, metric := range opts.NamedMetrics {
		if named[metric] || !metricSet[metric] {
			return nil, fmt.Errorf("stats: duplicate or unknown headline metric %q", metric)
		}
		named[metric] = true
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
		ids := opts.Plan[metric]
		expected := len(ids)
		if expected == 0 {
			ids = blockIDs
		} else {
			// Keep the historical resampling order without changing the
			// caller's chronological plan for the first 12 blocks.
			ids = slices.Sorted(slices.Values(ids))
		}
		margin := opts.Margin
		if m, ok := opts.Margins[metric]; ok && m > 0 {
			margin = m
		}
		for i := 0; i < len(contestants); i++ {
			for j := i + 1; j < len(contestants); j++ {
				a, b := contestants[i], contestants[j]
				if !opts.wants(a, b) {
					continue
				}
				r := Result{Pair: [2]string{a, b}, Metric: metric, Expected: expected, Margin: margin, PValue: 1}
				var logs []float64
				for _, blk := range ids {
					va, oka := byBlock[blk][a][metric]
					vb, okb := byBlock[blk][b][metric]
					switch {
					case !oka && !okb:
						r.Missing = append(r.Missing, blk+" (both)")
					case !oka:
						r.Missing = append(r.Missing, blk+" ("+a+")")
					case !okb:
						r.Missing = append(r.Missing, blk+" ("+b+")")
					case va.group != vb.group:
						r.Missing = append(r.Missing, blk+" (different attempts or masks)")
					default:
						logs = append(logs, logRatio(va.value, vb.value))
					}
				}
				r.Blocks = len(logs)
				// A partial sample supplies no estimate or rank test. Keep its
				// place at p=1 so the other tests get no easier by losing data.
				if r.Blocks == 0 || r.Blocks < r.Expected {
					results = append(results, r)
					continue
				}
				medLog := median(logs)
				r.MedianRatio = math.Exp(medLog)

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
					r.PValue = signedRankP(logs)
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

	holmAdjust(results, named)

	for k := range results {
		r := &results[k]
		r.Verdict = INCONCLUSIVE
		if r.Blocks < max(opts.MinBlocks, r.Expected) {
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

func (o Options) wants(a, b string) bool {
	return len(o.Pairs) == 0 || slices.Contains(o.Pairs, [2]string{a, b}) || slices.Contains(o.Pairs, [2]string{b, a})
}

// logRatio is log(a/b). A zero against something counts as a factor of 10^9.
func logRatio(a, b float64) float64 {
	const zero = 9 * math.Ln10
	switch {
	case a == b:
		return 0
	case a == 0:
		return -zero
	case b == 0:
		return zero
	}
	return math.Log(a / b)
}

// signedRankP is the two-sided p-value of the exact Wilcoxon signed-rank test.
// Blocks without a difference say nothing and are left out. Equal differences
// share their mean rank; ranks are doubled to stay whole.
func signedRankP(logs []float64) float64 {
	var d []float64
	for _, v := range logs {
		if v != 0 {
			d = append(d, v)
		}
	}
	slices.SortFunc(d, func(a, b float64) int { return cmp.Compare(math.Abs(a), math.Abs(b)) })
	ranks := make([]int, len(d))
	total, positive := 0, 0
	for i := 0; i < len(d); {
		j := i
		for j < len(d) && math.Abs(d[j]) == math.Abs(d[i]) {
			j++
		}
		for k := i; k < j; k++ {
			ranks[k] = i + 1 + j // twice the mean of ranks i+1 to j
			total += ranks[k]
			if d[k] > 0 {
				positive += ranks[k]
			}
		}
		i = j
	}
	// ways[s] is the share of all sign patterns whose positive ranks sum to s.
	ways := make([]float64, total+1)
	ways[0] = 1
	for _, r := range ranks {
		for s := total; s >= 0; s-- {
			ways[s] /= 2
			if s >= r {
				ways[s] += ways[s-r] / 2
			}
		}
	}
	tail := 0.0
	for s := 0; s <= min(positive, total-positive); s++ {
		tail += ways[s]
	}
	return min(1, 2*tail)
}

// holmAdjust leaves unplanned observations visible without giving them
// an adjusted p-value or a chance to win.
func holmAdjust(results []Result, named map[string]bool) {
	var order []int
	for i := range results {
		if len(named) == 0 || named[results[i].Metric] {
			order = append(order, i)
		} else {
			results[i].HolmP = math.NaN()
		}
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
		adj := results[idx].PValue * float64(len(order)-rank)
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
