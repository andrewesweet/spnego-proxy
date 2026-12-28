package main

import (
	"testing"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bench"
	"github.com/andrewesweet/spnego-proxy/lab/internal/stats"
)

// A value that a busy helper explains is a limit. A value that is simply gone
// remains a fault of the lab.
func TestMeasuredMetrics(t *testing.T) {
	busy := map[string]float64{"cpu_sec_per_gib": 1, "helper_limited": 1}
	for _, c := range []struct {
		name  string
		spoil func(rows []bench.Row)
		want  []helperLimit
	}{
		{"every row is limited", func([]bench.Row) {}, []helperLimit{{metric: "S4/gib_per_s", rows: 6, comparisons: 3}}},
		{"a value is gone for no reason", func(rows []bench.Row) { rows[1].Metrics = map[string]float64{"cpu_sec_per_gib": 1} }, []helperLimit{{metric: "S4/gib_per_s", rows: 4, comparisons: 1}}},
		{"a block was discarded", func(rows []bench.Row) { rows[3].Discarded, rows[4].Discarded, rows[5].Discarded = true, true, true }, nil},
		{"b and c have no reason", func(rows []bench.Row) {
			for i := range rows {
				if rows[i].Contestant != "a" {
					rows[i].Metrics = map[string]float64{"cpu_sec_per_gib": 1}
				}
			}
		}, nil},
	} {
		sum := &bench.Summary{Comparison: &stats.Comparison{Results: []stats.Result{{Metric: "S4/cpu_sec_per_gib", Blocks: 2}}}}
		for _, pair := range [][2]string{{"a", "b"}, {"a", "c"}, {"b", "c"}} {
			sum.Comparison.Results = append(sum.Comparison.Results, stats.Result{Metric: "S4/gib_per_s", Pair: pair})
		}
		for block := range 2 {
			for _, name := range []string{"a", "b", "c"} {
				sum.Rows = append(sum.Rows, bench.Row{Scenario: "S4", Block: block, Contestant: name, Valid: true, Metrics: busy})
			}
		}
		c.spoil(sum.Rows)
		complete, limits := measuredMetrics(sum, 2)
		if complete != 1 || len(limits) != len(c.want) || len(limits) == 1 && limits[0] != c.want[0] {
			t.Errorf("%s: complete %d, limits %+v, want %+v", c.name, complete, limits, c.want)
		}
	}
}
