package bench

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPoolReport(t *testing.T) {
	session := func(rate float64, revision string) string {
		dir := t.TempDir()
		f, err := os.Create(filepath.Join(dir, "rows.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for block := range 12 {
			for name, p99 := range map[string]float64{"fast": 1, "slow": 2} {
				row := Row{Scenario: "S1", Block: block, Contestant: name, Budget: 1, Rate: rate, GitRevision: revision, Valid: true,
					Metrics: map[string]float64{"cpu_per_1k": 1, "p50_ms": 1, "p99_ms": p99 + float64(block)/1000}}
				if err := writeJSONLine(f, row); err != nil {
					t.Fatal(err)
				}
			}
		}
		return dir
	}
	first := session(500, "r1")
	text, err := PoolReport([]string{first, session(500, "r1")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"| fast | 24 |", "| p99_ms | fast/slow | 24 |"} {
		if !strings.Contains(text, want) {
			t.Errorf("the pooled report lacks %q", want)
		}
	}
	for name, other := range map[string]string{"another load": session(600, "r1"), "another revision": session(500, "r2")} {
		if _, err := PoolReport([]string{first, other}, nil); err == nil {
			t.Errorf("%s: pooled without an error", name)
		}
	}
	if _, err := PoolReport([]string{first}, []string{"S8"}); err == nil {
		t.Error("reported a scenario that has no rows")
	}
}

func TestPoolRefusesAnotherVersion(t *testing.T) {
	session := func(version int) string {
		dir := t.TempDir()
		f, err := os.Create(filepath.Join(dir, "rows.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for _, name := range []string{"a", "b"} {
			row := Row{Scenario: "S4", Version: version, Contestant: name, Budget: 1, GitRevision: "r1", Valid: true, GenCPUShare: 0.5, GenPeakShare: 0.625, GenCPUList: "6-11",
				Metrics: map[string]float64{"cpu_sec_per_gib": 1, "gib_per_s": 1}}
			if err := writeJSONLine(f, row); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	now := scenarioVersions["S4"]
	text, err := PoolReport([]string{session(now), session(now)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := "| a | 2 | 0% | 50% | 0% | 62% | - | 6-11 | - |"; !strings.Contains(text, want) {
		t.Errorf("the report lacks %q:\n%s", want, text)
	}
	if _, err := PoolReport([]string{session(0), session(now)}, nil); err == nil || !strings.Contains(err.Error(), "version") {
		t.Errorf("old and new S4 were pooled: %v", err)
	}
}

func TestBlocksKeepTheirNumbersWhenASessionSkipsAScenario(t *testing.T) {
	p := &pool{plans: []sessionPlan{{Blocks: 2}, {Blocks: 3, Scenarios: []string{"S1"}}, {Blocks: 2}}}
	for scenario, want := range map[string][]string{"S1": {"0", "1", "2", "3", "4", "5", "6"}, "S4": {"0", "1", "5", "6"}} {
		if got := p.blockIDs(scenario); !slices.Equal(got, want) {
			t.Errorf("%s: blocks %v, want %v", scenario, got, want)
		}
	}
}
