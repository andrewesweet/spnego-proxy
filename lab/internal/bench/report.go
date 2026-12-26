package bench

import (
	"fmt"
	"math"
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

func renderReport(opts Options, root, revision string, versions map[string]string, rates map[string]float64, capacities map[string]map[string]float64, trials []CapacityTrial, rows []Row, cmp *stats.Comparison) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# spnego-proxy benchmark report\n\n")
	fmt.Fprintf(&b, "- Time (UTC): %s\n", nowUTC())
	fmt.Fprintf(&b, "- Git revision: `%s`\n", revision)
	fmt.Fprintf(&b, "- Budget: %d vCPU per proxy; mask A = `%s`, mask B = `%s`; generator pinned 8-11; upstream pinned 4-7\n", opts.Budget, maskCPUs(opts.Budget, "A"), maskCPUs(opts.Budget, "B"))
	fmt.Fprintf(&b, "- Blocks: %d; scenarios: %s; contestants: %s\n", opts.Blocks, strings.Join(opts.Scenarios, ", "), strings.Join(contestantNames(opts.Contestants), ", "))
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
				fmt.Fprintf(&b, "| %s | %s | %.0f | %.0f |\n", sc, c.Name, cap, rates[sc])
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
		fmt.Fprintf(&b, "| Contestant | Valid rows | %s |\n", strings.Join(reportMetrics(sc), " | "))
		fmt.Fprintf(&b, "|---|---:|%s\n", strings.Repeat("---:|", len(reportMetrics(sc))))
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
				for _, m := range reportMetrics(sc) {
					if v, ok := row.Metrics[m]; ok {
						vals[m] = append(vals[m], v)
					}
				}
			}
			var cells []string
			for _, m := range reportMetrics(sc) {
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
					winner := "-"
					if res.Verdict == stats.WIN {
						winner = res.Winner
					}
					fmt.Fprintf(&b, "| %s | %s/%s | %d | %s | %s | %.4f | %.4f | %.0f%% | %s | %s |\n",
						metric, res.Pair[0], res.Pair[1], res.Blocks, ratio, ci, res.PValue, res.HolmP, res.Margin*100, res.Verdict, winner)
				}
				b.WriteString("\n")
			}
		}
	}

	fmt.Fprintf(&b, "## Validation\n\n")
	validCount := len(rows) - countInvalid(rows)
	discardCount := 0
	for _, r := range rows {
		if r.Discarded {
			discardCount++
		}
	}
	fmt.Fprintf(&b, "- Rows: %d valid (%d discarded for other-process CPU > 1.0 core), %d INVALID out of %d\n", validCount, discardCount, len(rows)-validCount, len(rows))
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
	fmt.Fprintf(&b, "- Every row records errors, upstream count against generator count, violations, CPU shares, thread counts, git revision and tool versions.\n\n")

	fmt.Fprintf(&b, "## Rows\n\n")
	fmt.Fprintf(&b, "| Scenario | Block | Order | Contestant | Mask | Valid | Discarded | Other cores | Errors | Upstream/Gen | Viol | Gen CPU | Up CPU | Proxy CPU | Proxy threads |\n")
	fmt.Fprintf(&b, "|---|---:|---:|---|---|---|---|---:|---:|---|---:|---:|---:|---:|---:|\n")
	for _, row := range SortRows(rows) {
		valid := "yes"
		if !row.Valid {
			valid = "NO"
		}
		disc := "no"
		if row.Discarded {
			disc = "DISCARD"
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %s | %s | %s | %s | %.2f | %d | %d/%d | %d | %.1f%% | %.1f%% | %.1f%% | %d |\n",
			row.Scenario, row.Block, row.Order, row.Contestant, row.Mask, valid, disc, row.OtherCPUCores, row.Errors.Total,
			row.UpstreamCount, row.GeneratorCount, row.Violations,
			row.GenCPUShare*100, row.UpstreamShare*100, row.ProxyCPUShare*100, row.ProxyThreads)
	}
	b.WriteString("\n")
	return b.String()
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
