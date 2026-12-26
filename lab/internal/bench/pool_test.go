package bench

import (
	"os"
	"path/filepath"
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
