package bench

import (
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/andrewesweet/spnego-proxy/lab/internal/stats"
)

// ReportOptions describes the measurements declared before an optimisation
// round. Without Metrics the report uses the ordinary race margins instead.
type ReportOptions struct {
	Scenarios []string
	Metrics   []string
	Pair      [2]string // candidate, baseline
	Blocks    int       // planned per session, for old results without plan.json
}

// Report reads existing sessions only. A profile label keeps different
// budgets and network conditions separate within one family of claims.
func Report(dirs []string, config ReportOptions) (string, error) {
	if config.Blocks < 0 || len(dirs) == 0 {
		return "", fmt.Errorf("need results directories and a non-negative block count")
	}
	var files []os.FileInfo
	profiles := map[string][]string{}
	for _, arg := range dirs {
		label, dir := "", arg
		if len(config.Metrics) > 0 {
			if name, path, ok := strings.Cut(arg, "="); ok && !strings.Contains(name, "/") {
				if name == "" {
					return "", fmt.Errorf("empty profile in %q", arg)
				}
				label, dir = name+"/", path
			}
		}
		file, err := os.Stat(filepath.Join(dir, "rows.jsonl"))
		if err != nil {
			return "", err
		}
		for _, prior := range files {
			if os.SameFile(file, prior) {
				return "", fmt.Errorf("repeated session %s", dir)
			}
		}
		files = append(files, file)
		profiles[label] = append(profiles[label], dir)
	}
	if len(config.Metrics) == 0 {
		p, err := readPool(dirs, config)
		if err != nil {
			return "", err
		}
		cmp, err := p.compare()
		if err != nil {
			return "", err
		}
		return p.render(cmp)
	}

	pair := config.Pair
	if pair == [2]string{} {
		pair = [2]string{"new", "old"}
	}
	if pair[0] == "" || pair[1] == "" || pair[0] == pair[1] {
		return "", fmt.Errorf("need two distinct contestants, candidate/baseline")
	}
	var first *pool
	var input comparisonInput
	var details strings.Builder
	var labels, notes []string
	unranked := map[string]bool{}
	for label := range profiles {
		labels = append(labels, label)
	}
	slices.Sort(labels)
	for _, label := range labels {
		p, err := readPool(profiles[label], config)
		if err != nil {
			return "", err
		}
		if first == nil {
			first = p
		}
		if first.revision != p.revision || first.plans[0].Quick != p.plans[0].Quick {
			return "", fmt.Errorf("profiles differ in revision or quick mode")
		}
		if !sameHelpers(first.plans[0], p.plans[0]) {
			return "", fmt.Errorf("profiles differ in the generator or upstream")
		}
		for _, name := range pair {
			if first.plans[0].Binaries[name] != p.plans[0].Binaries[name] {
				return "", fmt.Errorf("profiles differ in binary for %s", name)
			}
		}
		names := contestantNames(p.opts.Contestants)
		if !slices.Contains(names, pair[0]) || !slices.Contains(names, pair[1]) {
			return "", fmt.Errorf("expected %s/%s, got %v (use -pair candidate/baseline)", pair[0], pair[1], names)
		}
		if err := input.add(label, p, claimMetrics); err != nil {
			return "", err
		}
		if label != "" {
			fmt.Fprintf(&details, "## Profile %s\n\n", strings.TrimSuffix(label, "/"))
		}
		p.opts.Pairs = [][2]string{pair}
		unranked[label+"S4/"+transferSeconds] = helperLimited(pair, p.rows)
		for _, note := range limitNotes(p.opts, p.rows) {
			notes = append(notes, label+note)
		}
		text, err := p.render(nil)
		if err != nil {
			return "", err
		}
		details.WriteString(text)
	}
	cmp, err := input.compare([][2]string{pair}, config.Metrics)
	if err != nil {
		return "", err
	}
	// Extra blocks resolve uncertainty about harm. Never give a planned
	// gain a second test at the same significance level. Incomplete claims
	// stay at p=1, even if only the extension lost a pair.
	gains := cmp
	plan := maps.Clone(cmp.Options.Plan)
	extended := false
	for _, r := range cmp.Results {
		if r.Expected == 24 && r.Blocks == 24 {
			plan[r.Metric] = plan[r.Metric][:12]
			extended = true
		}
	}
	if extended {
		input.options.Plan = plan
		gains, err = input.compare([][2]string{pair}, config.Metrics)
		if err != nil {
			return "", err
		}
	}
	var limits strings.Builder
	renderLimits(&limits, notes)
	return renderRound(gains, cmp, pair, unranked) + limits.String() + details.String(), nil
}

// roundDecision implements "Accepting a round" in optimise.md. Both
// percentages are changes from the baseline in the metric's own units.
func roundDecision(r stats.Result, higher bool, blocks int) (gain, safe string) {
	if r.Blocks != blocks {
		return "not measured", "not measured"
	}
	if blocks != 12 && blocks != 24 {
		return "exploratory", "exploratory"
	}
	// The canonical ratio may have gone through log, exp and a reciprocal.
	// Allow for their rounding at an inclusive gain or strict loss boundary.
	const epsilon = 1e-14
	improved := r.MedianRatio <= 1-r.Margin/2+epsilon && r.CIHigh < 1-epsilon
	clear := r.CIHigh < 1+r.Margin-epsilon
	overlaps := r.CILow < 1+r.Margin-epsilon
	if higher {
		improved = r.MedianRatio >= 1+r.Margin/2-epsilon && r.CILow > 1+epsilon
		clear = r.CILow > 1-r.Margin+epsilon
		overlaps = r.CIHigh > 1-r.Margin+epsilon
	}
	gain = "no"
	if improved {
		if math.IsNaN(r.HolmP) {
			gain = "unplanned"
		} else if r.HolmP < 0.05 {
			gain = "yes"
		}
	}
	safe = "yes"
	if !clear {
		safe = "loss"
		if overlaps {
			safe = "not established"
		}
		if blocks == 12 && overlaps {
			safe = "12 more blocks"
		}
	}
	return gain, safe
}

func orient(r stats.Result, candidate string) stats.Result {
	if r.Pair[0] != candidate {
		r.MedianRatio, r.CILow, r.CIHigh = 1/r.MedianRatio, 1/r.CIHigh, 1/r.CILow
	}
	return r
}

// renderRound names no gain for the metrics in unranked. It still says whether
// they got worse.
func renderRound(gains, cmp *stats.Comparison, pair [2]string, unranked map[string]bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Optimisation round\n\nRatios are %s/%s. Holm correction covers %s. Other improvements are unplanned.\n\n", pair[0], pair[1], strings.Join(cmp.Options.NamedMetrics, ", "))
	b.WriteString("Gain uses the first 12 planned blocks. A second row at 24 tests only for harm. Other counts are exploratory.\n\n")
	b.WriteString("| Metric | Better | Blocks | Median ratio | 95% CI | raw p | Holm p | Gain | No harm |\n|---|---|---:|---:|---|---:|---:|---|---|\n")
	for i, r := range gains.Results {
		n := r.Expected
		higher := cmp.Options.HigherBetter[r.Metric]
		direction := "lower"
		if higher {
			direction = "higher"
		}
		if r.Blocks != n {
			fmt.Fprintf(&b, "| %s | %s | %d of %d | not measured | - | - | - | not measured | not measured |\n", r.Metric, direction, r.Blocks, n)
			continue
		}
		r = orient(r, pair[0])
		gain, safe := roundDecision(r, higher, n)
		if unranked[r.Metric] {
			gain = notRanked
		}
		full := cmp.Results[i]
		if full.Expected != n {
			safe = "see 24 blocks"
		}
		holm := "-"
		if !math.IsNaN(r.HolmP) {
			holm = fmt.Sprintf("%.6g", r.HolmP)
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %.5g (%+.2f%%) | [%.5g, %.5g] | %.6g | %s | %s | %s |\n",
			r.Metric, direction, r.Blocks, r.MedianRatio, stats.Percent(r.MedianRatio), r.CILow, r.CIHigh, r.PValue, holm, gain, safe)
		if full.Expected != n {
			full = orient(full, pair[0])
			_, safe = roundDecision(full, higher, full.Expected)
			fmt.Fprintf(&b, "| %s | %s | 24 | %.5g (%+.2f%%) | [%.5g, %.5g] | - | - | - | %s |\n",
				full.Metric, direction, full.MedianRatio, stats.Percent(full.MedianRatio), full.CILow, full.CIHigh, safe)
		}
	}
	b.WriteString("\n")
	renderLosses(&b, cmp)
	return b.String()
}
