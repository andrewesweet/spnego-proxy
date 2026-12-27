package bench

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func plantedRow(block int, name string) Row {
	p50, p99 := 1.0, 10.0
	if name == "old" {
		p50, p99 = 1.1, 11.0
	}
	return Row{
		Scenario: "S1", Block: block, Contestant: name, Mask: "A", Budget: 1,
		Valid: true, Rate: 500, GitRevision: "r1",
		ToolVersions: map[string]string{"go": "1.26"},
		Metrics:      map[string]float64{"cpu_per_1k": 1, "p50_ms": p50, "p99_ms": p99},
	}
}

func plantedRows(blocks int) []Row {
	var rows []Row
	for block := range blocks {
		for _, name := range []string{"new", "old"} {
			row := plantedRow(block, name)
			rows = append(rows, row)
		}
	}
	return rows
}

func plantedSession(t *testing.T, rows []Row) string {
	t.Helper()
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "rows.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, row := range rows {
		if err := writeJSONLine(f, row); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func comparisonLine(t *testing.T, report, metric, pair string) string {
	t.Helper()
	prefix := "| " + metric + " | " + pair + " |"
	for _, line := range strings.Split(report, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	t.Fatalf("report has no row for %s %s:\n%s", metric, pair, report)
	return ""
}

func TestPoolReportLostMetrics(t *testing.T) {
	for _, tc := range []struct {
		name     string
		edit     func(*Row)
		p99, p50 int
	}{
		{"invalid side", func(r *Row) { r.Valid = r.Contestant != "new" }, 0, 0},
		{"absent metric", func(r *Row) { delete(r.Metrics, "p99_ms") }, 0, 12},
		{"discarded block", func(r *Row) { r.Discarded = r.Block == 0 }, 11, 11},
		{"different attempts", func(r *Row) {
			if r.Block == 0 && r.Contestant == "new" {
				r.Attempt++
			}
		}, 11, 11},
		{"different masks", func(r *Row) {
			if r.Block == 0 && r.Contestant == "new" {
				r.Mask = "B"
			}
		}, 11, 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := plantedRows(12)
			for i := range rows {
				tc.edit(&rows[i])
			}
			report, err := PoolReport([]string{plantedSession(t, rows)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			for metric, n := range map[string]int{"p99_ms": tc.p99, "p50_ms": tc.p50} {
				line := comparisonLine(t, report, metric, "new/old")
				want := fmt.Sprintf("| %d of 12 | not measured |", n)
				if n == 12 {
					want = "| 12 |"
				}
				if !strings.Contains(line, want) {
					t.Errorf("want %q in %q", want, line)
				}
			}
		})
	}
}

func TestPoolReportRetainedAttempts(t *testing.T) {
	rows := plantedRows(6)
	discarded := slices.Clone(rows[:2])
	for i := range discarded {
		discarded[i].Discarded = true
		rows[i].Attempt++
	}
	first := plantedSession(t, append(discarded, rows...))
	second := plantedSession(t, rows[:len(rows)-1])
	report, err := PoolReport([]string{first, second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(report, "| p99_ms | new/old | 11 of 12 | not measured |") ||
		!strings.Contains(report, "S1/p99_ms new/old lost 11 (old)") || !strings.Contains(report, "| new | 12 |") {
		t.Error("lost partner, incorrect retry or pooled block number")
	}
	dup := rows[0]
	dup.Attempt++
	if _, err := PoolReport([]string{plantedSession(t, append(rows, dup))}, nil); err == nil {
		t.Error("accepted two retained rows for one contestant and block")
	}
}

func TestNullIsNotZero(t *testing.T) {
	dir := plantedSession(t, plantedRows(12))
	path := filepath.Join(dir, "rows.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(string(data), `"p99_ms":10`, `"p99_ms":null`, 1)
	body = strings.Replace(body, `"p50_ms":1`, `"p50_ms":0`, 1)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := Report([]string{dir}, ReportOptions{Metrics: []string{"S1/p99_ms"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "S1/p99_ms new/old lost 0 (new)") || !strings.Contains(out, "| S1/p50_ms | lower | 12 |") {
		t.Fatal("null is missing, zero is measured")
	}
}
