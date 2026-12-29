package bench

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

func TestParseWinLine(t *testing.T) {
	r, err := parseWinLine("WINLOAD 1798273115911 1087 42343750 16406250 625000 1801973760\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if r.timestampMs != 1798273115911 || r.interval != 1087*time.Millisecond {
		t.Errorf("time = %d %v", r.timestampMs, r.interval)
	}
	if r.otherTicks != 42343750 || r.vmTicks != 16406250 || r.selfTicks != 625000 || r.freeBytes != 1801973760 {
		t.Errorf("fields = %+v", r)
	}
	first, err := parseWinLine("WINLOAD 1798273114824 0 5014644375000 16932343750 26093750 1191366656")
	if err != nil || first.interval != 0 {
		t.Fatalf("first line: %+v err=%v", first, err)
	}
	for _, bad := range []string{
		"",
		"WINLOAD 1 2 3 4 5",
		"OTHER 1 2 3 4 5 6",
		"WINLOAD x 2 3 4 5 6",
		"WINLOAD 1 -2 3 4 5 6",
		"WINLOAD 1 2 -3 4 5 6",
		"WINLOAD 1 2 3 4 5 -6",
		"WINLOAD 1 2 3 4 5 6 7",
	} {
		if _, err := parseWinLine(bad); err == nil {
			t.Errorf("parseWinLine(%q) accepted malformed line", bad)
		}
	}
}

func TestAggregateWinOverlap(t *testing.T) {
	base := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)
	readings := []winReading{
		{
			at:         base.Add(time.Second),
			interval:   time.Second,
			otherTicks: 20_000_000, // 2 CPU seconds over [0,1]
			vmTicks:    5_000_000,
			selfTicks:  1_000_000, // 0.1 CPU second
			freeBytes:  800 << 20,
		},
		{
			at:         base.Add(2 * time.Second),
			interval:   time.Second,
			otherTicks: 10_000_000, // 1 CPU second over [1,2]
			vmTicks:    2_000_000,
			selfTicks:  500_000, // 0.05 CPU second
			freeBytes:  400 << 20,
		},
	}
	got := aggregateWin(readings, base.Add(500*time.Millisecond), base.Add(1500*time.Millisecond))
	if math.Abs(got.otherCores-1.5) > 1e-9 {
		t.Errorf("otherCores = %g, want 1.5", got.otherCores)
	}
	if math.Abs(got.samplerCPU-0.075) > 1e-9 {
		t.Errorf("samplerCPU = %g, want 0.075", got.samplerCPU)
	}
	if got.minFree != 400<<20 {
		t.Errorf("minFree = %d, want %d", got.minFree, 400<<20)
	}
	empty := aggregateWin(readings, base.Add(3*time.Second), base.Add(4*time.Second))
	if empty.otherCores != 0 || empty.minFree != 0 || empty.samplerCPU != 0 {
		t.Errorf("no overlap = %+v, want zeros", empty)
	}
}

func TestS6ValidationRequiresBlockedWrites(t *testing.T) {
	base := func() (*Row, *load.Result) {
		row := &Row{Scenario: "S6", Valid: true, Metrics: map[string]float64{}}
		gen := &load.Result{SlowRequests: 64}
		return row, gen
	}
	row, gen := base()
	validateS6Slow(row, gen, 64, 0)
	if row.Valid || !strings.Contains(row.InvalidReason, "not held back") {
		t.Fatalf("zero blocked writes: valid=%v reason=%q", row.Valid, row.InvalidReason)
	}
	row, gen = base()
	validateS6Slow(row, gen, 64, 5)
	if !row.Valid {
		t.Fatalf("blocked writes rejected: %q", row.InvalidReason)
	}
	row, gen = base()
	gen.SlowFinished = 1
	validateS6Slow(row, gen, 64, 5)
	if row.Valid || !strings.Contains(row.InvalidReason, "finished early") {
		t.Fatalf("finished slow reader: valid=%v reason=%q", row.Valid, row.InvalidReason)
	}
	row, gen = base()
	gen.SlowErrors.BadHash = 1
	validateS6Slow(row, gen, 64, 5)
	if row.Valid || !strings.Contains(row.InvalidReason, "slow reader errors") {
		t.Fatalf("slow error: valid=%v reason=%q", row.Valid, row.InvalidReason)
	}
	row, gen = base()
	gen.SlowRequests = 63
	validateS6Slow(row, gen, 64, 5)
	if row.Valid || !strings.Contains(row.InvalidReason, "slow requests") {
		t.Fatalf("missing slow request: valid=%v reason=%q", row.Valid, row.InvalidReason)
	}
}

func TestReportSaysWhenWindowsWasNotWatched(t *testing.T) {
	opts := Options{Budget: 1, Blocks: 1, Scenarios: []string{"S1"}, WorkDir: "/tmp/lab-report"}
	md := renderReport(opts, ".", "rev", map[string]string{}, map[string]float64{}, map[string]map[string]float64{}, nil, nil, nil, nil, windowsReport{Note: "powershell.exe absent"}, "")
	if !strings.Contains(md, "not watched (powershell.exe absent)") {
		t.Fatalf("report missing not-watched line:\n%s", md)
	}
	if !strings.Contains(md, "Windows load and free memory were not measured") {
		t.Fatalf("report missing validation note:\n%s", md)
	}
}

func TestReportWarnsWhenWindowsFreeMemoryIsLow(t *testing.T) {
	opts := Options{Budget: 1, Blocks: 1, Scenarios: []string{"S1"}, WorkDir: "/tmp/lab-report"}
	rows := []Row{{
		Scenario: "S1", Contestant: "go", Valid: true, Discarded: false,
		WindowsWatched: true, WindowsMinFreeBytes: 100 << 20,
	}}
	md := renderReport(opts, ".", "rev", map[string]string{}, map[string]float64{}, map[string]map[string]float64{}, nil, rows, nil, nil,
		windowsReport{Watched: true, SamplerCPU: 1, SamplerWall: 10 * time.Second}, "")
	if !strings.Contains(md, "WARNING: Windows free physical memory below 500 MiB") {
		t.Fatalf("report missing low-memory warning:\n%s", md)
	}
	if rows[0].Discarded {
		t.Fatal("low Windows free memory must not discard a row")
	}
}
