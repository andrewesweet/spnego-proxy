package bench

import (
	"math/rand"
	"strings"
	"testing"
)

// Four languages in two sessions of 16 blocks. Each final version takes half of what its baseline takes, and the final versions are equal.
func TestFinalRaceOfEightPrograms(t *testing.T) {
	opts := Options{Blocks: 16, Scenarios: []string{"S1", "S2", "S8"}}
	var names []string
	languages := []string{"go", "rust", "blood", "goose"}
	for i, l := range languages {
		names = append(names, l+"-base", l+"-final")
		opts.Pairs = append(opts.Pairs, [2]string{l + "-final", l + "-base"})
		for _, other := range languages[:i] {
			opts.Pairs = append(opts.Pairs, [2]string{other + "-final", l + "-final"})
		}
	}
	session := func(seed int64) string {
		var rows []Row
		for block, plan := range planBlocks(names, opts.Blocks, rand.New(rand.NewSource(seed))) {
			for _, sc := range opts.Scenarios {
				for order, name := range plan.Order {
					row := Row{Scenario: sc, Block: block, Order: order, Contestant: name, Mask: plan.Mask, Budget: 1, GitRevision: "r", Valid: true, Metrics: map[string]float64{}}
					for _, metric := range claimMetrics(sc, 1) {
						row.Metrics[metric] = 100
						if strings.HasSuffix(name, "-final") {
							row.Metrics[metric] = 50 + float64(order)/100
						}
					}
					rows = append(rows, row)
				}
			}
		}
		opts.WorkDir = plantedSession(t, rows)
		opts.Contestants = nil
		for _, name := range names {
			opts.Contestants = append(opts.Contestants, Contestant{Name: name, Bin: "final_test.go"})
		}
		if err := writePlan(opts); err != nil {
			t.Fatal(err)
		}
		return opts.WorkDir
	}
	first, second := session(1), session(2)
	metrics := ClaimCount(opts.Scenarios...)
	for blocks, dirs := range map[string][]string{"16": {first}, "32": {first, second}} {
		text, err := PoolReport(dirs, nil)
		if err != nil {
			t.Fatal(err)
		}
		if wins, equal := strings.Count(text, "| WIN |"), strings.Count(text, "| EQUIVALENT |"); wins != 4*metrics || equal != 6*metrics {
			t.Errorf("%s blocks: %d wins and %d equal, want %d and %d", blocks, wins, equal, 4*metrics, 6*metrics)
		}
		if line := comparisonLine(t, text, "startup_ms", "goose-base/goose-final"); !strings.Contains(line, "| "+blocks+" |") || !strings.HasSuffix(line, "| WIN | goose-final |") {
			t.Errorf("%s blocks: %s", blocks, line)
		}
	}
	opts.Pairs = opts.Pairs[1:]
	if _, err := PoolReport([]string{first, session(3)}, nil); err == nil {
		t.Error("pooled two sessions that name different pairs")
	}
}
