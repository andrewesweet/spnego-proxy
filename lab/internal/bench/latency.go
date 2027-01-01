package bench

import (
	"fmt"
	"math"
	"math/rand"
	"slices"
	"strings"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
	"github.com/andrewesweet/spnego-proxy/lab/internal/stats"
)

// DirectName is the entry of a race without a proxy: the generator asks the upstream itself.
const DirectName = "direct"

func Direct() Contestant { return Contestant{Name: DirectName} }

func (c Contestant) direct() bool { return c.Name == DirectName }

var directScenarios = []string{"S1", "S1max", "S2", "S2max", "S1light", "S1mid", "S1high", "S2light", "S2mid", "S2high",
	"S3down", "S3up", "S3both", "S4down", "S4up", "S4both"}

func (o *Options) proxies() []Contestant {
	return slices.DeleteFunc(slices.Clone(o.Contestants), Contestant.direct)
}

func (o *Options) runners(scenario string) []Contestant {
	if slices.Contains(directScenarios, scenario) {
		return o.Contestants
	}
	return o.proxies()
}

type loadLevel struct {
	of    string
	index int
}

var loadLevels = map[string]loadLevel{
	"S1light": {"S1", 0}, "S1mid": {"S1", 1}, "S1high": {"S1", 2},
	"S1bulk": {"S1", 0}, "S2light": {"S2", 0}, "S2mid": {"S2", 1}, "S2high": {"S2", 2},
}

func isLoadLevel(scenario string) bool { return loadLevels[scenario].of != "" }

func checkLoads(opts Options) error {
	for _, sc := range opts.Scenarios {
		l := loadLevels[sc]
		if l.of == "" {
			continue
		}
		rates := opts.Loads[l.of]
		if len(rates) != 3 || !(0 < rates[0] && rates[0] < rates[1] && rates[1] < rates[2] && !math.IsInf(rates[2], 1)) {
			return fmt.Errorf("%s needs -loads-s%s with a light, a middle and a high rate, e.g. 2000,8000,14000", sc, l.of[1:])
		}
	}
	return nil
}

const loadLevelTunnels = 256

// queueFor lets a proxy stand still for a second. The requests of that time then count as slow and not as missed.
func queueFor(rate float64, workers int) int {
	return int(rate)/workers + 64
}

// minForP999 leaves ten requests above the p99.9 of one run.
const minForP999 = 10_000

func (row *Row) fillLatency(gen *load.Result) {
	l := gen.Latency
	row.Buckets = gen.Buckets
	row.Windows = gen.Windows
	if len(gen.Windows) > 0 {
		row.Metrics["steady_p50_ms"] = steady(gen.Windows, func(w load.Window) float64 { return w.P50 })
		row.Metrics["steady_p90_ms"] = steady(gen.Windows, func(w load.Window) float64 { return w.P90 })
		row.Metrics["steady_p99_ms"] = steady(gen.Windows, func(w load.Window) float64 { return w.P99 })
	}
	row.Metrics["p90_ms"] = l.P90Ms
	row.Metrics["max_ms"] = l.MaxMs
	row.Metrics["p99_minus_p50_ms"] = l.P99Ms - l.P50Ms
	if l.Count >= minForP999 {
		row.Metrics["p999_ms"] = l.P999Ms
	}
}

type latencyRuns map[string]map[int]load.Buckets

func latencyRunsOf(sc string, rows []Row) latencyRuns {
	runs := latencyRuns{}
	for _, row := range rows {
		if row.Scenario != sc || !row.Valid || row.Discarded || len(row.Buckets) == 0 {
			continue
		}
		if runs[row.Contestant] == nil {
			runs[row.Contestant] = map[int]load.Buckets{}
		}
		runs[row.Contestant][row.Block] = row.Buckets
	}
	return runs
}

func (r latencyRuns) together(h *load.Histogram, name string, blocks []int) {
	*h = load.Histogram{}
	for _, block := range blocks {
		_ = h.AddBuckets(r[name][block])
	}
}

func (r latencyRuns) blocks(names ...string) []int {
	var out []int
	for block := range r[names[0]] {
		if !slices.ContainsFunc(names, func(n string) bool { return r[n][block] == nil }) {
			out = append(out, block)
		}
	}
	slices.Sort(out)
	return out
}

const latencyResamples = 1000

type interval struct{ value, low, high float64 }

// compare takes each percentile over all requests of both programs, and its interval from a bootstrap over whole blocks.
func (r latencyRuns) compare(a, b string, quantiles []float64, f func(a, b float64) float64) []interval {
	blocks := r.blocks(a, b)
	if len(blocks) == 0 {
		return nil
	}
	ha, hb := new(load.Histogram), new(load.Histogram)
	at := func(blocks []int) []float64 {
		r.together(ha, a, blocks)
		r.together(hb, b, blocks)
		out := make([]float64, len(quantiles))
		for i, q := range quantiles {
			out[i] = f(ha.Quantile(q).Seconds()*1000, hb.Quantile(q).Seconds()*1000)
		}
		return out
	}
	rng := rand.New(rand.NewSource(1))
	boot := make([][]float64, len(quantiles))
	sample := make([]int, len(blocks))
	for range latencyResamples {
		for i := range sample {
			sample[i] = blocks[rng.Intn(len(blocks))]
		}
		for i, v := range at(sample) {
			boot[i] = append(boot[i], v)
		}
	}
	out := make([]interval, len(quantiles))
	for i, v := range at(blocks) {
		slices.Sort(boot[i])
		out[i] = interval{v, boot[i][latencyResamples*25/1000], boot[i][latencyResamples*975/1000-1]}
	}
	return out
}

func renderLatency(b *strings.Builder, sc string, opts Options, rows []Row) {
	runs := latencyRunsOf(sc, rows)
	if len(runs) == 0 {
		return
	}
	fmt.Fprintf(b, "### %s, all runs together\n\nMilliseconds from the time at which a request was due.\n\n", sc)
	b.WriteString("| Program | Runs | Requests | Above p99.9 | p50 | p90 | p99 | p99.9 | Largest | p99 minus p50 |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	h := new(load.Histogram)
	for _, c := range opts.Contestants {
		if len(runs[c.Name]) == 0 {
			continue
		}
		runs.together(h, c.Name, runs.blocks(c.Name))
		s := h.Summary()
		fmt.Fprintf(b, "| %s | %d | %d | %d | %.4g | %.4g | %.4g | %.4g | %.4g | %.4g |\n", c.Name, len(runs[c.Name]), s.Count, s.Count/1000,
			s.P50Ms, s.P90Ms, s.P99Ms, s.P999Ms, s.MaxMs, s.P99Ms-s.P50Ms)
	}
	b.WriteString("\n")

	if len(runs[DirectName]) > 0 {
		fmt.Fprintf(b, "### %s, the part of the proxy\n\nEach percentile minus that of `%s`, in milliseconds, with a 95%% interval over the blocks. The rest is the part of the lab.\n\n", sc, DirectName)
		b.WriteString("| Program | p50 | p90 | p99 | p99.9 |\n|---|---:|---:|---:|---:|\n")
		for _, c := range opts.proxies() {
			cells := runs.compare(c.Name, DirectName, []float64{0.5, 0.9, 0.99, 0.999}, func(a, b float64) float64 { return a - b })
			if cells == nil {
				continue
			}
			fmt.Fprintf(b, "| %s |", c.Name)
			for _, x := range cells {
				fmt.Fprintf(b, " %.4g [%.4g, %.4g] |", x.value, x.low, x.high)
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	fmt.Fprintf(b, "### %s, p99.9 of all runs together (no winner)\n\n| Pair (A/B) | Blocks | A/B | 95%% CI |\n|---|---:|---:|---|\n", sc)
	names := contestantNames(opts.proxies())
	slices.Sort(names)
	pairs := opts.Pairs
	if len(pairs) == 0 {
		pairs = allPairs(names)
	}
	for _, p := range pairs {
		ratio := runs.compare(p[0], p[1], []float64{0.999}, func(a, b float64) float64 { return a / b })
		if ratio == nil {
			fmt.Fprintf(b, "| %s/%s | 0 | not measured | - |\n", p[0], p[1])
			continue
		}
		fmt.Fprintf(b, "| %s/%s | %d | %.3f (%+.1f%%) | [%.3f, %.3f] |\n", p[0], p[1], len(runs.blocks(p[0], p[1])),
			ratio[0].value, stats.Percent(ratio[0].value), ratio[0].low, ratio[0].high)
	}
	b.WriteString("\n")
}

// proxyIsLimit is the share of its CPUs from which on the proxy itself holds the rate back.
const proxyIsLimit = 0.95

var saturated = map[string]string{"S1max": "throughput_rps", "S2max": "tunnels_per_s", "S3down": "gib_per_s", "S3up": "gib_per_s",
	"S3both": "gib_per_s", "S4down": "gib_per_s", "S4up": "gib_per_s", "S4both": "gib_per_s"}

// renderCeiling says for each program whether the proxy or the lab was the limit.
func renderCeiling(b *strings.Builder, sc string, opts Options, rows []Row) {
	metric := saturated[sc]
	if metric == "" {
		return
	}
	type seen struct{ rate, proxy, generator, upstream []float64 }
	programs := map[string]*seen{}
	for _, row := range rows {
		if row.Scenario != sc || !row.Valid || row.Discarded {
			continue
		}
		s := programs[row.Contestant]
		if s == nil {
			s = &seen{}
			programs[row.Contestant] = s
		}
		if v, ok := row.Metrics[metric]; ok {
			s.rate = append(s.rate, v)
		}
		s.proxy = append(s.proxy, row.ProxyCPUShare)
		s.generator = append(s.generator, row.GenCPUShare)
		s.upstream = append(s.upstream, row.UpstreamShare)
	}
	alone := 0.0
	if s := programs[DirectName]; s != nil && len(s.rate) > 0 {
		alone, _, _ = medianValues(s.rate)
	}
	fmt.Fprintf(b, "### %s, who was the limit\n\nMedian share of the CPUs that each side may use. A proxy that is busy for %.0f%% or more is the limit itself. ", sc, 100*proxyIsLimit)
	b.WriteString("One that is less busy waited for the lab or for something else, and its rate is not its ceiling.\n\n")
	if sc == "S2max" {
		b.WriteString("A proxy has one address and opens a connection to the upstream for each tunnel. From about 32,000 tunnels/s on it has to search for a free port, or from 14,000 with `LAB_NET=host`. A rate near that is a limit of the ports.\n\n")
	}
	b.WriteString("| Program | Rate as a share of `direct` | Proxy | Generator | Upstream | Limit |\n|---|---:|---:|---:|---:|---|\n")
	for _, c := range opts.runners(sc) {
		s := programs[c.Name]
		if s == nil {
			continue
		}
		part, limit := "-", "not the proxy"
		if alone > 0 && len(s.rate) > 0 {
			rate, _, _ := medianValues(s.rate)
			part = fmt.Sprintf("%.0f%%", 100*rate/alone)
		}
		proxy, _, _ := medianValues(s.proxy)
		if proxy >= proxyIsLimit {
			limit = "the proxy"
		}
		generator, _, _ := medianValues(s.generator)
		upstream, _, _ := medianValues(s.upstream)
		fmt.Fprintf(b, "| %s | %s | %.0f%% | %.0f%% | %.0f%% | %s |\n", c.Name, part, 100*proxy, 100*generator, 100*upstream, limit)
	}
	b.WriteString("\n")
}

func allPairs(names []string) (pairs [][2]string) {
	for i, a := range names {
		for _, b := range names[i+1:] {
			pairs = append(pairs, [2]string{a, b})
		}
	}
	return pairs
}
