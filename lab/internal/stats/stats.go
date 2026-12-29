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

type Sample struct {
	Block      string
	Group      string
	Contestant string
	Metrics    map[string]float64
}

type Verdict string

const (
	WIN          Verdict = "WIN"
	EQUIVALENT   Verdict = "EQUIVALENT"
	INCONCLUSIVE Verdict = "INCONCLUSIVE"
)

type Options struct {
	Alpha        float64
	Resamples    int
	Seed         int64
	Margin       float64
	Margins      map[string]float64
	HigherBetter map[string]bool
	MinBlocks    int
	Plan         map[string][]string
	NamedMetrics []string
	Pairs        [][2]string
}

type Result struct {
	Pair        [2]string
	Metric      string
	Blocks      int
	Expected    int
	Missing     []string
	MedianRatio float64
	CILow       float64
	CIHigh      float64
	PValue      float64
	HolmP       float64
	Margin      float64
	Verdict     Verdict
	Winner      string
	High        string
}

type Comparison struct {
	Options Options
	Results []Result
}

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
		lowBand := 1 / highBand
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
			ranks[k] = i + 1 + j
			total += ranks[k]
			if d[k] > 0 {
				positive += ranks[k]
			}
		}
		i = j
	}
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

func Percent(ratio float64) float64 { return (ratio - 1) * 100 }
