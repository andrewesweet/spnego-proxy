package bench

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"math"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/stats"
)

func medianValues(v []float64) (float64, float64, float64) {
	if len(v) == 0 {
		return math.NaN(), math.NaN(), math.NaN()
	}
	cp := append([]float64(nil), v...)
	sort.Float64s(cp)
	min, max := cp[0], cp[len(cp)-1]
	med := cp[len(cp)/2]
	if len(cp)%2 == 0 {
		med = (cp[len(cp)/2-1] + cp[len(cp)/2]) / 2
	}
	return med, min, max
}

func fileHash(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unreadable"
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func renderReport(opts Options, root, revision string, versions map[string]string, rates map[string]float64, capacities map[string]map[string]float64, trials []CapacityTrial, rows []Row, cmp, diagnostics *stats.Comparison, win windowsReport, failures string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# spnego-proxy benchmark report\n\n")
	fmt.Fprintf(&b, "- Time (UTC): %s\n", nowUTC())
	fmt.Fprintf(&b, "- Lab revision: `%s`\n", revision)
	fmt.Fprintf(&b, "- Budget: %d vCPU per proxy; mask A = `%s`, mask B = `%s`; the CPUs of the helpers are in the rows\n", opts.Budget, maskCPUs(opts.Budget, "A"), maskCPUs(opts.Budget, "B"))
	fmt.Fprintf(&b, "- Blocks: %d; scenarios: %s; contestants: %s\n", opts.Blocks, strings.Join(opts.Scenarios, ", "), strings.Join(contestantNames(opts.Contestants), ", "))
	if opts.Unlocked {
		fmt.Fprintf(&b, "- Taken without the lock, beside other runs: counts only, no comparison\n")
	}
	if opts.OrderSeed != 0 {
		fmt.Fprintf(&b, "- Order seed: %d\n", opts.OrderSeed)
	}
	for _, c := range opts.Contestants {
		if c.Bin == "" {
			continue
		}
		fmt.Fprintf(&b, "- Binary of %s: sha256 `%s`\n", c.Name, fileHash(c.Bin))
	}
	if opts.Workload.Name != "" {
		fmt.Fprintf(&b, "- Workload: held-out variant `%s`, not the published scenarios\n", opts.Workload.Name)
	}
	fmt.Fprintf(&b, "- Fixed rates: ")
	if len(rates) == 0 {
		fmt.Fprintf(&b, "none\n")
	} else {
		var parts []string
		for _, sc := range opts.Scenarios {
			if r := rates[sc]; r > 0 {
				parts = append(parts, fmt.Sprintf("%s=%.0f req/s", sc, r))
			}
		}
		fmt.Fprintf(&b, "%s\n", strings.Join(parts, ", "))
	}
	var tv []string
	for _, k := range []string{"go", "rustc", "blood", "oha", "kernel", "git"} {
		if v, ok := versions[k]; ok {
			tv = append(tv, fmt.Sprintf("%s=%s", k, v))
		}
	}
	fmt.Fprintf(&b, "- Tools: %s\n", strings.Join(tv, "; "))
	fmt.Fprintf(&b, "- Shared-host note: other agents share this guest; treat these numbers as rehearsal unless the host was quiet.\n")
	if win.Watched {
		wall := win.SamplerWall.Seconds()
		pct := 0.0
		if wall > 0 {
			pct = win.SamplerCPU / wall * 100
		}
		fmt.Fprintf(&b, "- Windows host: watched; sampler CPU %.3f s over %.1f s (%.1f%% of one core)\n", win.SamplerCPU, wall, pct)
	} else {
		reason := win.Note
		if reason == "" {
			reason = "not available"
		}
		fmt.Fprintf(&b, "- Windows host: not watched (%s)\n", reason)
	}
	fmt.Fprintf(&b, "- Raw rows: `%s`; capacity trials: `capacity.jsonl`\n\n", filepathBase(opts.WorkDir)+"/rows.jsonl")

	if len(trials) > 0 {
		fmt.Fprintf(&b, "## Capacity\n\n")
		fmt.Fprintf(&b, "| Scenario | Contestant | Confirmed capacity (req/s) | Fixed comparison rate (req/s) |\n")
		fmt.Fprintf(&b, "|---|---|---:|---:|\n")
		for _, sc := range opts.Scenarios {
			for _, c := range opts.Contestants {
				cap := capacities[sc][c.Name]
				if cap == 0 {
					continue
				}
				rate := fmt.Sprintf("%.0f", rates[sc])
				if sc == "S7" {
					rate = "own saturation"
				}
				fmt.Fprintf(&b, "| %s | %s | %.0f | %s |\n", sc, c.Name, cap, rate)
			}
		}
		b.WriteString("\n")
	}

	headerDone := map[string]bool{}
	for _, sc := range opts.Scenarios {
		if !headerDone[sc] {
			fmt.Fprintf(&b, "## %s\n\n", sc)
			headerDone[sc] = true
		}
		// Per-contestant medians.
		fmt.Fprintf(&b, "### %s medians (valid rows)\n\n", sc)
		fmt.Fprintf(&b, "| Contestant | Valid rows | %s |\n", strings.Join(reportMetrics(sc, opts.Budget), " | "))
		fmt.Fprintf(&b, "|---|---:|%s\n", strings.Repeat("---:|", len(reportMetrics(sc, opts.Budget))))
		for _, c := range opts.Contestants {
			n := 0
			vals := map[string][]float64{}
			for _, row := range rows {
				if row.Scenario != sc || row.Contestant != c.Name {
					continue
				}
				if !row.Valid || row.Discarded {
					continue
				}
				n++
				for _, m := range reportMetrics(sc, opts.Budget) {
					if v, ok := row.Metrics[m]; ok {
						vals[m] = append(vals[m], v)
					}
				}
			}
			var cells []string
			for _, m := range reportMetrics(sc, opts.Budget) {
				med, mn, mx := medianValues(vals[m])
				if math.IsNaN(med) {
					cells = append(cells, "-")
				} else if mn == mx {
					cells = append(cells, fmt.Sprintf("%.4g", med))
				} else {
					cells = append(cells, fmt.Sprintf("%.4g [%.4g–%.4g]", med, mn, mx))
				}
			}
			fmt.Fprintf(&b, "| %s | %d | %s |\n", c.Name, n, strings.Join(cells, " | "))
		}
		b.WriteString("\n")

		if sc == "S7" {
			renderS7Steps(&b, opts, rows)
		}
		if sc == "S3" || sc == "S4" {
			renderShares(&b, sc, opts, rows)
		}

		// Pairwise comparisons from stats.
		if cmp != nil {
			var pairResults []stats.Result
			for _, res := range cmp.Results {
				if strings.HasPrefix(res.Metric, sc+"/") {
					pairResults = append(pairResults, res)
				}
			}
			if len(pairResults) > 0 {
				fmt.Fprintf(&b, "### %s paired comparisons\n\n", sc)
				fmt.Fprintf(&b, "| Metric | Pair (A/B) | Blocks | Median A/B | 95%% CI | raw p | Holm p | Margin | Verdict | Winner |\n")
				fmt.Fprintf(&b, "|---|---|---:|---:|---|---:|---:|---:|---|---|\n")
				for _, res := range pairResults {
					metric := strings.TrimPrefix(res.Metric, sc+"/")
					ratio := fmt.Sprintf("%.3f (%+.1f%%)", res.MedianRatio, stats.Percent(res.MedianRatio))
					ci := fmt.Sprintf("[%.3f, %.3f]", res.CILow, res.CIHigh)
					if res.Blocks < res.Expected {
						// An estimate from the pairs that are left could come from what was lost.
						fmt.Fprintf(&b, "| %s | %s/%s | %d of %d | not measured | - | - | - | %.0f%% | %s | - |\n",
							metric, res.Pair[0], res.Pair[1], res.Blocks, res.Expected, res.Margin*100, res.Verdict)
						continue
					}
					verdict, winner := string(res.Verdict), "-"
					if sc == "S4" && metric == transferSeconds && helperLimited(res.Pair, rows) {
						verdict = notRanked
					} else if res.Verdict == stats.WIN {
						winner = res.Winner
					}
					fmt.Fprintf(&b, "| %s | %s/%s | %d | %s | %s | %.4f | %.4f | %.0f%% | %s | %s |\n",
						metric, res.Pair[0], res.Pair[1], res.Blocks, ratio, ci, res.PValue, res.HolmP, res.Margin*100, verdict, winner)
				}
				b.WriteString("\n")
			}
		}
		renderDiagnostics(&b, sc, diagnostics)
		if sc == "S4" {
			renderLimits(&b, limitNotes(opts, rows))
		}
	}

	b.WriteString(failures)
	renderLosses(&b, cmp)
	fmt.Fprintf(&b, "## Validation\n\n")
	validCount := len(rows) - countInvalid(rows)
	discardCount := 0
	for _, r := range rows {
		if r.Discarded {
			discardCount++
		}
	}
	fmt.Fprintf(&b, "- Rows: %d valid (%d discarded for other-process CPU > 1.0 core or page cache emptied or reclaimed), %d INVALID out of %d\n", validCount, discardCount, len(rows)-validCount, len(rows))
	if discardCount > 0 {
		maxOther := 0.0
		for _, r := range rows {
			if r.Discarded && r.OtherCPUCores > maxOther {
				maxOther = r.OtherCPUCores
			}
		}
		fmt.Fprintf(&b, "- Discarded rows observed up to %.2f cores from other processes and are excluded from medians and comparisons\n", maxOther)
	}
	if len(rows) == 0 {
		fmt.Fprintf(&b, "- No rows were recorded.\n")
	}
	if invalidRows := invalidRowList(rows); len(invalidRows) > 0 {
		fmt.Fprintf(&b, "- INVALID rows are excluded from every median and comparison:\n")
		for _, r := range invalidRows {
			fmt.Fprintf(&b, "  - %s block %d %s: %s\n", r.Scenario, r.Block, r.Contestant, r.InvalidReason)
		}
	}
	maxGen, maxUp, maxProxy := 0.0, 0.0, 0.0
	for _, row := range rows {
		if !row.Valid || row.Discarded {
			continue
		}
		if row.GenCPUShare > maxGen {
			maxGen = row.GenCPUShare
		}
		if row.UpstreamShare > maxUp {
			maxUp = row.UpstreamShare
		}
		if row.ProxyCPUShare > maxProxy {
			maxProxy = row.ProxyCPUShare
		}
	}
	fmt.Fprintf(&b, "- Peak valid CPU shares: generator %.1f%%, upstream %.1f%%, proxy %.1f%% of their budgeted vCPUs\n", maxGen*100, maxUp*100, maxProxy*100)
	if win.Watched {
		var minFree int64
		low := 0
		var lowIDs []string
		for _, row := range rows {
			if !row.WindowsWatched {
				continue
			}
			if minFree == 0 || row.WindowsMinFreeBytes < minFree {
				minFree = row.WindowsMinFreeBytes
			}
			if row.WindowsMinFreeBytes > 0 && row.WindowsMinFreeBytes < windowsFreeWarnBytes {
				low++
				lowIDs = append(lowIDs, fmt.Sprintf("%s block %d %s", row.Scenario, row.Block, row.Contestant))
			}
		}
		fmt.Fprintf(&b, "- Windows host: lowest free physical memory %.0f MiB; sampler cost %.3f CPU s (%.1f%% of one core)\n", float64(minFree)/(1<<20), win.SamplerCPU, func() float64 {
			if win.SamplerWall > 0 {
				return win.SamplerCPU / win.SamplerWall.Seconds() * 100
			}
			return 0
		}())
		if low > 0 {
			fmt.Fprintf(&b, "- WARNING: Windows free physical memory below 500 MiB in %d row(s) (warning only, not a discard): %s\n", low, strings.Join(lowIDs, "; "))
		}
	} else {
		fmt.Fprintf(&b, "- Windows host: not watched; Windows load and free memory were not measured.\n")
	}
	fmt.Fprintf(&b, "- Every row records errors, upstream count against generator count, violations, CPU shares, thread counts, git revision and tool versions.\n\n")

	fmt.Fprintf(&b, "## Rows\n\n")
	fmt.Fprintf(&b, "| Scenario | Block | Order | Contestant | Mask | Valid | Discarded | Other cores | Win cores | Win free MiB | Errors | Upstream/Gen | Viol | Gen CPU | Up CPU | Proxy CPU | Proxy threads |\n")
	fmt.Fprintf(&b, "|---|---:|---:|---|---|---|---|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|\n")
	for _, row := range SortRows(rows) {
		valid := "yes"
		if !row.Valid {
			valid = "NO"
		}
		disc := "no"
		if row.Discarded {
			disc = "DISCARD"
		}
		winCores := "-"
		winFree := "-"
		if row.WindowsWatched {
			winCores = fmt.Sprintf("%.2f", row.WindowsOtherCores)
			winFree = fmt.Sprintf("%.0f", float64(row.WindowsMinFreeBytes)/(1<<20))
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %s | %s | %s | %s | %.2f | %s | %s | %d | %d/%d | %d | %.1f%% | %.1f%% | %.1f%% | %d |\n",
			row.Scenario, row.Block, row.Order, row.Contestant, row.Mask, valid, disc, row.OtherCPUCores, winCores, winFree, row.Errors.Total,
			row.UpstreamCount, row.GeneratorCount, row.Violations,
			row.GenCPUShare*100, row.UpstreamShare*100, row.ProxyCPUShare*100, row.ProxyThreads)
	}
	b.WriteString("\n")
	return b.String()
}

// renderDiagnostics compares pairs without a verdict.
func renderDiagnostics(b *strings.Builder, sc string, diagnostics *stats.Comparison) {
	if diagnostics == nil {
		return
	}
	header := false
	for _, res := range diagnostics.Results {
		metric, ok := strings.CutPrefix(res.Metric, sc+"/")
		if !ok {
			continue
		}
		if !header {
			fmt.Fprintf(b, "### %s paired diagnostics (no winner)\n\n| Metric | Pair (A/B) | Blocks | Median A/B | 95%% CI |\n|---|---|---:|---:|---|\n", sc)
			header = true
		}
		if res.Blocks < res.Expected {
			fmt.Fprintf(b, "| %s | %s/%s | %d of %d | not measured | - |\n", metric, res.Pair[0], res.Pair[1], res.Blocks, res.Expected)
			continue
		}
		fmt.Fprintf(b, "| %s | %s/%s | %d | %.3f (%+.1f%%) | [%.3f, %.3f] |\n", metric, res.Pair[0], res.Pair[1], res.Blocks,
			res.MedianRatio, stats.Percent(res.MedianRatio), res.CILow, res.CIHigh)
	}
	if header {
		b.WriteString("\n")
	}
}

const notRanked = "not ranked"

// helperLimited reports whether a helper was too busy in S4 beside one of the pair.
func helperLimited(pair [2]string, rows []Row) bool {
	return limitedBy("S4", pair[0], rows) != "" || limitedBy("S4", pair[1], rows) != ""
}

// limitNotes says for each pair what a busy helper leaves of the time of S4.
func limitNotes(opts Options, rows []Row) []string {
	pairs := opts.Pairs
	if len(pairs) == 0 {
		names := contestantNames(opts.Contestants)
		slices.Sort(names)
		for i, a := range names {
			for _, b := range names[i+1:] {
				pairs = append(pairs, [2]string{a, b})
			}
		}
	}
	var notes []string
	for _, pair := range pairs {
		a, b := pair[0], pair[1]
		byA, byB := limitedBy("S4", a, rows), limitedBy("S4", b, rows)
		if byA == "" && byB == "" {
			continue
		}
		if byA != "" && byB != "" {
			notes = append(notes, fmt.Sprintf("%s/%s: %s was %s, and %s was %s. A tie between them says nothing about the proxies, and the size of a difference is uncertain.", a, b, a, byA, b, byB))
			continue
		}
		limited, other, by := a, b, byA
		if byA == "" {
			limited, other, by = b, a, byB
		}
		notes = append(notes, fmt.Sprintf("%s/%s: %s was %s, so its time is an upper bound. A gain of %s is at least as large as shown. A tie, or a gain of %s, may come from the limit.", a, b, limited, by, limited, other))
	}
	return notes
}

func renderLimits(b *strings.Builder, notes []string) {
	if len(notes) == 0 {
		return
	}
	fmt.Fprintf(b, "`S4/%s` is not ranked for these pairs, with a helper at %.0f%% or more of its CPUs:\n\n", transferSeconds, helperLimit*100)
	for _, note := range notes {
		fmt.Fprintf(b, "- %s\n", note)
	}
	b.WriteString("\n")
}

// limitedBy says in how many rows of a contestant a helper was too busy for the
// figures to be the proxy's.
func limitedBy(sc, name string, rows []Row) string {
	n, generator, upstream := 0, 0, 0
	for _, row := range rows {
		if row.Scenario != sc || row.Contestant != name || !row.Valid || row.Discarded {
			continue
		}
		n++
		if row.GenCPUShare >= helperLimit {
			generator++
		}
		if row.UpstreamShare >= helperLimit {
			upstream++
		}
	}
	var parts []string
	if generator > 0 {
		parts = append(parts, fmt.Sprintf("limited by the generator in %d of %d rows", generator, n))
	}
	if upstream > 0 {
		parts = append(parts, fmt.Sprintf("limited by the upstream in %d of %d rows", upstream, n))
	}
	return strings.Join(parts, ", ")
}

// renderShares shows whether the proxy or a helper set the pace of a bulk run.
func renderShares(b *strings.Builder, sc string, opts Options, rows []Row) {
	fmt.Fprintf(b, "### %s busy shares\n\nMedian share of the CPUs each process may use, then the most in any %s of any row.\n", sc, peakInterval)
	fmt.Fprintf(b, "Throughput counts as the proxy's only while both helpers stay below %.0f%%.\n\n", helperLimit*100)
	fmt.Fprintf(b, "| Contestant | Version | Proxy | Generator | Upstream | Generator peak | Upstream peak | Generator CPUs | Upstream CPUs |\n|---|---:|---:|---:|---:|---:|---:|---|---|\n")
	for _, c := range opts.Contestants {
		var proxy, gen, up []float64
		var genPeak, upPeak float64
		version := 0
		genCPUs, upCPUs := "-", "-"
		for _, row := range rows {
			if row.Scenario != sc || row.Contestant != c.Name || !row.Valid || row.Discarded {
				continue
			}
			version = max(1, row.Version)
			genCPUs, upCPUs = cmp.Or(row.GenCPUList, "-"), cmp.Or(row.UpstreamCPUList, "-")
			proxy, gen, up = append(proxy, row.ProxyCPUShare*100), append(gen, row.GenCPUShare*100), append(up, row.UpstreamShare*100)
			genPeak, upPeak = max(genPeak, row.GenPeakShare*100), max(upPeak, row.UpstreamPeakShare*100)
		}
		if len(proxy) == 0 {
			continue
		}
		p, _, _ := medianValues(proxy)
		g, _, _ := medianValues(gen)
		u, _, _ := medianValues(up)
		fmt.Fprintf(b, "| %s | %d | %.0f%% | %.0f%% | %.0f%% | %s | %s | %s | %s |\n", c.Name, version, p, g, u, peakCell(genPeak), peakCell(upPeak), genCPUs, upCPUs)
	}
	b.WriteString("\n")
}

// peakCell leaves a gap for rows from before the peaks were recorded.
func peakCell(share float64) string {
	if share == 0 {
		return "-"
	}
	return fmt.Sprintf("%.0f%%", share)
}

func renderS7Steps(b *strings.Builder, opts Options, rows []Row) {
	type stepAgg struct {
		goodput, p99, missed                        []float64
		proxy, gen, upstream                        []float64
		notMeasured                                 int
		connect, status, timeout, reset, short, bad []float64
	}
	aggs := map[string]map[string]*stepAgg{}
	var order []string
	for _, row := range rows {
		if row.Scenario != "S7" || !row.Valid || row.Discarded {
			continue
		}
		byName := aggs[row.Contestant]
		if byName == nil {
			byName = map[string]*stepAgg{}
			aggs[row.Contestant] = byName
		}
		for _, st := range row.Steps {
			if _, ok := byName[st.Name]; !ok {
				byName[st.Name] = &stepAgg{}
				seen := false
				for _, n := range order {
					if n == st.Name {
						seen = true
						break
					}
				}
				if !seen {
					order = append(order, st.Name)
				}
			}
			a := byName[st.Name]
			a.proxy = append(a.proxy, 100*st.ProxyCPUShare)
			a.gen = append(a.gen, 100*st.GenCPUShare)
			a.upstream = append(a.upstream, 100*st.UpstreamShare)
			if st.NotMeasured != "" {
				a.notMeasured++
				continue
			}
			a.goodput = append(a.goodput, st.GoodputRPS)
			a.p99 = append(a.p99, st.P99Ms)
			a.missed = append(a.missed, float64(st.Missed))
			a.connect = append(a.connect, float64(st.Errors.Connect))
			a.status = append(a.status, float64(st.Errors.Status))
			a.timeout = append(a.timeout, float64(st.Errors.Timeout))
			a.reset = append(a.reset, float64(st.Errors.Reset))
			a.short = append(a.short, float64(st.Errors.ShortBody))
			a.bad = append(a.bad, float64(st.Errors.BadHash))
		}
	}
	if len(order) == 0 {
		return
	}
	fmt.Fprintf(b, "### S7 steps (valid rows, medians)\n\n")
	fmt.Fprintf(b, "A step is NOT MEASURED in a row whose generator used more than %.0f%% of its CPUs in that step. Its figures are left out, and so is the row's share at 2x. The CPU shares are of all valid rows.\n\n", helperLimit*100)
	fmt.Fprintf(b, "| Contestant | Step | NOT MEASURED | Proxy CPU %% | Generator CPU %% | Upstream CPU %% | Goodput req/s | p99 ms | Missed | connect | status | timeout | reset | short_body | bad_hash |\n")
	fmt.Fprintf(b, "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	med := func(v []float64) string {
		if len(v) == 0 {
			return "-"
		}
		m, _, _ := medianValues(v)
		return fmt.Sprintf("%.4g", m)
	}
	for _, c := range opts.Contestants {
		byName := aggs[c.Name]
		if byName == nil {
			continue
		}
		for _, name := range order {
			a := byName[name]
			if a == nil {
				continue
			}
			fmt.Fprintf(b, "| %s | %s | %d of %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				c.Name, name, a.notMeasured, len(a.gen), med(a.proxy), med(a.gen), med(a.upstream), med(a.goodput), med(a.p99), med(a.missed),
				med(a.connect), med(a.status), med(a.timeout), med(a.reset), med(a.short), med(a.bad))
		}
	}
	b.WriteString("\n")
	writeS7Where(b, rows)
}

// writeS7Where shows each row by itself, so that a poor one explains itself.
func writeS7Where(b *strings.Builder, rows []Row) {
	fmt.Fprintf(b, "### S7, where the arrivals were at the end of the 2x step (valid rows)\n\n")
	fmt.Fprintf(b, "The first four counts are connections. Unanswered: the request is sent, and no answer is here. Unread: the kernel has the answer, and the generator has not read it. Unsent: the generator has not written the request. Idle: no request. Waiting arrivals have no connection yet. Dropped ones got none in 50 ms, over the whole step.\n\n")
	fmt.Fprintf(b, "| Contestant | Block | Goodput req/s | Proxy CPU %% | Unanswered | Unread | Unsent | Idle | Waiting | Dropped |\n")
	fmt.Fprintf(b, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, r := range rows {
		if r.Scenario != "S7" || !r.Valid || r.Discarded {
			continue
		}
		for _, st := range r.Steps {
			if st.Multiplier == 2 {
				w := st.AtEnd
				fmt.Fprintf(b, "| %s | %d | %.0f | %.0f | %d | %d | %d | %d | %d | %d |\n",
					r.Contestant, r.Block, st.GoodputRPS, 100*st.ProxyCPUShare, w.Unanswered, w.Unread, w.Unsent, w.Idle, w.Waiting, st.NotOffered)
			}
		}
	}
	b.WriteString("\n")
}

func maskCPUs(budget int, mask string) string {
	_, lim := limitsFor(budget, mask)
	return lim.CPUs
}

func contestantNames(cs []Contestant) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Name
	}
	return out
}

func countInvalid(rows []Row) int {
	n := 0
	for _, r := range rows {
		if !r.Valid {
			n++
		}
	}
	return n
}

func invalidRowList(rows []Row) []Row {
	var out []Row
	for _, r := range rows {
		if !r.Valid {
			out = append(out, r)
		}
	}
	return out
}

func filepathBase(p string) string {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return p
	}
	return p[i+1:]
}

func nowUTC() string {
	return time.Now().UTC().Format(time.RFC3339)
}

// The raw rows and descriptive medians retain a surviving partner. None of
// these incomplete comparisons contributes an estimate to the paired table.
func renderLosses(b *strings.Builder, cmp *stats.Comparison) {
	if cmp == nil {
		return
	}
	first := true
	for _, r := range cmp.Results {
		if len(r.Missing) == 0 {
			continue
		}
		if first {
			b.WriteString("## Missing pairs\n\nEach entry gives the block and the missing side. Valid partners remain in the descriptive medians. An incomplete metric proves neither gain nor no harm. Its place in the Holm family, if named, counts at p = 1.\n\n")
			first = false
		}
		fmt.Fprintf(b, "- %s %s/%s lost %s\n", r.Metric, r.Pair[0], r.Pair[1], strings.Join(r.Missing, ", "))
	}
	if !first {
		b.WriteString("\n")
	}
}
