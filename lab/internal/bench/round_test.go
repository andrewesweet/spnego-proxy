package bench

import (
	"math"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/stats"
)

func TestPlannedRound(t *testing.T) {
	// The candidate sorts last. A 5% CPU saving, 12.5% p99 saving and
	// 10% p50 loss are exactly on the three relevant boundaries.
	rows := plantedRows(12)
	for i := range rows {
		r := &rows[i]
		if r.Contestant == "new" {
			r.Contestant = "trial"
			r.Metrics = map[string]float64{"cpu_per_1k": 95, "p50_ms": 110, "p99_ms": 87.5}
		} else {
			r.Metrics = map[string]float64{"cpu_per_1k": 100, "p50_ms": 100, "p99_ms": 100}
		}
	}
	first := plantedSession(t, rows)
	for i := range rows {
		rows[i].Budget = 2
	}
	second := plantedSession(t, rows)
	cfg := ReportOptions{Pair: [2]string{"trial", "old"}, Metrics: []string{"one/S1/cpu_per_1k", "two/S1/p99_ms"}}
	report, err := Report([]string{"one=" + first, "two=" + second}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for metric, want := range map[string]string{
		"one/S1/cpu_per_1k": "| 0.000488281 | 0.000976562 | yes | yes |",
		"two/S1/p99_ms":     "| 0.000488281 | 0.000976562 | yes | yes |",
		"two/S1/cpu_per_1k": "| - | unplanned | yes |",
		"one/S1/p50_ms":     "| - | no | loss |",
	} {
		line := comparisonLine(t, report, metric, "lower")
		if !strings.Contains(line, want) {
			t.Errorf("want %q in %q", want, line)
		}
	}
}

func TestLostTail(t *testing.T) {
	rows := plantedRows(12)
	dir := plantedSession(t, rows[:22])
	opts := Options{WorkDir: dir, Blocks: 12, Scenarios: []string{"S1"}, Contestants: []Contestant{{Name: "old"}, {Name: "new"}}}
	for i := range opts.Contestants {
		opts.Contestants[i].Bin = filepath.Join(dir, "rows.jsonl")
	}
	if err := writePlan(opts); err != nil {
		t.Fatal(err)
	}
	cfg := ReportOptions{Metrics: []string{"S1/p99_ms"}}
	report, err := Report([]string{dir}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(report, "| S1/p99_ms | lower | 11 of 12 | not measured | - | - | - | not measured | not measured |") ||
		!strings.Contains(report, "S1/p99_ms new/old lost 11 (both)") {
		t.Error("missing final block not accounted for")
	}
	if _, err := Report([]string{dir, dir}, cfg); err == nil {
		t.Error("counted one session twice")
	}
	cfg.Blocks = 11
	if _, err := Report([]string{dir}, cfg); err == nil {
		t.Error("allowed plan to shrink")
	}
}

func TestRoundThresholds(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		n                        int
		higher                   bool
		margin, ratio, lo, hi, p float64
		wantGain, wantSafe       string
	}{
		{"throughput", 12, true, .1, 1.05, 1.01, 1.09, .049, "yes", "yes"},
		{"p at limit", 12, true, .1, 1.05, 1.01, 1.09, .05, "no", "yes"},
		{"p99 below threshold", 12, false, .25, .876, .8, .9, .01, "no", "yes"},
		{"includes parity", 12, false, .1, .90, .8, 1, .01, "no", "yes"},
		{"at loss", 12, true, .1, .90, .90, .90, .5, "no", "loss"},
		{"too wide", 12, false, .25, 1, .95, 1.25, math.NaN(), "no", "12 more blocks"},
		{"still too wide", 24, false, .25, 1, .95, 1.25, math.NaN(), "no", "not established"},
		{"too few", 6, true, .1, 1.1, 1.09, 1.11, .04, "exploratory", "exploratory"},
	} {
		r := stats.Result{Blocks: tc.n, Margin: tc.margin, MedianRatio: tc.ratio, CILow: tc.lo, CIHigh: tc.hi, HolmP: tc.p}
		if gain, safe := roundDecision(r, tc.higher, tc.n); gain != tc.wantGain || safe != tc.wantSafe {
			t.Errorf("%s: %q, %q", tc.name, gain, safe)
		}
	}
}

func TestTargetedExtension(t *testing.T) {
	rows := plantedRows(12)
	first := plantedSession(t, append(rows, startupRows()...))
	opts := Options{WorkDir: first, Blocks: 12, Scenarios: []string{"S1", "S8"}}
	for _, name := range []string{"old", "new"} {
		opts.Contestants = append(opts.Contestants, Contestant{Name: name, Bin: filepath.Join(first, "rows.jsonl")})
	}
	// The first session includes S8. The second only repeats S1.
	if err := writePlan(opts); err != nil {
		t.Fatal(err)
	}
	// The extra 12 CPU measurements alone should never create a gain.
	for i := range rows {
		if rows[i].Contestant == "new" {
			rows[i].Metrics["cpu_per_1k"] = 0.5
		}
	}
	second := plantedSession(t, rows)
	opts.WorkDir = second
	opts.Scenarios = []string{"S1"}
	if err := writePlan(opts); err != nil {
		t.Fatal(err)
	}
	cfg := ReportOptions{Metrics: []string{"S8/startup_ms", "S1/cpu_per_1k"}}
	out, err := Report([]string{first, second}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "| S8/startup_ms | lower | 12 |") || !strings.Contains(out, "| S1/p99_ms | lower | 24 |") || strings.Contains(out, "## Missing pairs") {
		t.Error("targeted extension changed the wrong block count")
	}

	if line := comparisonLine(t, out, "S1/cpu_per_1k", "lower"); !strings.Contains(line, "| 12 | 1 (+0.00%) | [1, 1] | 1 | 1 | no |") {
		t.Errorf("gain retested at 24 blocks: %s", line)
	}
	for _, tc := range []struct {
		name string
		edit func(*Options)
	}{
		{"LAN", func(o *Options) { o.RTT = time.Millisecond }},
		{"quick", func(o *Options) { o.Quick = true }},
		{"workload", func(o *Options) { o.Workload.Conns = 5 }},
		{"binary", func(o *Options) { o.Contestants[0].Bin = filepath.Join(second, "rows.jsonl") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := opts
			bad.Contestants = slices.Clone(opts.Contestants)
			tc.edit(&bad)
			if err := writePlan(bad); err != nil {
				t.Fatal(err)
			}
			if _, err := Report([]string{first, second}, cfg); err == nil {
				t.Error("pooled different conditions")
			}
			cfg := ReportOptions{Metrics: []string{"one/S1/p99_ms"}}
			_, err := Report([]string{"one=" + first, "two=" + second}, cfg)
			if (err == nil) != (tc.name == "LAN" || tc.name == "workload") {
				t.Errorf("separate profiles: %v", err)
			}
		})
	}
}

func startupRows() []Row {
	rows := plantedRows(12)
	for i := range rows {
		rows[i].Scenario = "S8"
		rows[i].Metrics = map[string]float64{"startup_ms": 1}
	}
	return rows
}

func TestLostPairInExtension(t *testing.T) {
	// The incomplete p99 would have the smallest p-value in the first
	// 12 blocks. It must stay in the family at p=1 for the whole round.
	rows := append(plantedRows(12), startupRows()...)
	for i := range rows {
		r := &rows[i]
		if r.Scenario == "S8" && r.Contestant == "old" && r.Block != 0 {
			r.Metrics["startup_ms"] = 1.1
		}
		if r.Scenario == "S1" && r.Block == 0 {
			r.Metrics["p50_ms"] = 1
		}
	}
	first := plantedSession(t, rows)
	delete(rows[0].Metrics, "p99_ms")
	second := plantedSession(t, rows)
	cfg := ReportOptions{Metrics: []string{"S1/p99_ms", "S1/p50_ms", "S8/startup_ms"}}
	out, err := Report([]string{first, second}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "| S1/p99_ms | lower | 23 of 24 | not measured | - | - | - | not measured | not measured |") ||
		!strings.Contains(out, "S1/p99_ms new/old lost 12 (new)") {
		t.Errorf("missing p99 pair in the extension: %s", out)
	}
	// Eleven improvements and one tie give p=1/1024. Both complete
	// metrics still get the factor of three, including the lost p99.
	for _, key := range []string{"S1/p50_ms", "S8/startup_ms"} {
		line := comparisonLine(t, out, key, "lower")
		if !strings.Contains(line, "| 12 |") || !strings.Contains(line, "| 0.000976562 | 0.00292969 | yes | see 24 blocks |") {
			t.Errorf("unexpected gain decision: %s", line)
		}
		full := comparisonLine(t, out, key, "lower | 24")
		if !strings.HasSuffix(full, "| - | - | - | yes |") {
			t.Errorf("unexpected no-harm decision: %s", full)
		}
	}
}
