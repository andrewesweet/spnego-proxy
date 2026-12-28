package main

import (
	"testing"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bench"
	"github.com/andrewesweet/spnego-proxy/lab/internal/stats"
)

// A value that the helpers explain is a limit. A value that is simply gone
// remains a fault of the lab.
func TestMeasuredMetrics(t *testing.T) {
	run := func(second map[string]float64) (int, []helperLimit) {
		sum := &bench.Summary{Comparison: &stats.Comparison{Results: []stats.Result{
			{Metric: "S4/cpu_sec_per_gib", Blocks: 2, Expected: 2},
			{Metric: "S4/gib_per_s", Blocks: 0, Expected: 2, Pair: [2]string{"a", "b"}},
			{Metric: "S4/gib_per_s", Blocks: 0, Expected: 2, Pair: [2]string{"a", "c"}},
		}}}
		sum.Rows = []bench.Row{
			{Scenario: "S4", Valid: true, Metrics: map[string]float64{"cpu_sec_per_gib": 1, "helper_limited": 1}},
			{Scenario: "S4", Valid: true, Block: 1, Metrics: second},
			{Scenario: "S4", Valid: true, Discarded: true, Metrics: map[string]float64{}},
			{Scenario: "S1", Valid: true, Metrics: map[string]float64{}},
		}
		return measuredMetrics(sum, 2)
	}
	complete, limits := run(map[string]float64{"cpu_sec_per_gib": 1, "helper_limited": 1})
	if want := (helperLimit{metric: "S4/gib_per_s", rows: 2, of: 2, comparisons: 2}); complete != 1 || len(limits) != 1 || limits[0] != want {
		t.Errorf("limited in both rows: complete %d, limits %+v", complete, limits)
	}
	if complete, limits = run(map[string]float64{"cpu_sec_per_gib": 1}); complete != 1 || len(limits) != 0 {
		t.Errorf("a value is gone for no reason: complete %d, limits %+v", complete, limits)
	}
}
