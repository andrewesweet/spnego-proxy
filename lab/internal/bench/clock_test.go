package bench

import (
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

// pausedRow has one pause of 60 ms in its fourth window. The clock of CPU 2 saw it or not.
func pausedRow(block int, name string, p99 float64, paused, clock bool) Row {
	gen := &load.Result{Latency: load.LatencySummary{P50Ms: 0.5, P99Ms: p99}}
	for range 20 {
		gen.Windows = append(gen.Windows, load.Window{N: 750, P50: 500, P90: 700, P99: p99 * 1000, Max: 2000})
	}
	row := Row{Scenario: "S2mid", Block: block, Contestant: name, Budget: 1, Rate: 3000, GitRevision: "r1", Valid: true, ClockWatched: true,
		Metrics: map[string]float64{"p50_ms": 0.5, "p99_ms": p99}}
	if paused {
		gen.Windows[3] = load.Window{N: 750, P50: 500, P90: 40_000, P99: 58_000, Max: 60_000, Over5: 165, Over20: 120}
		row.Metrics["p99_ms"] = 30
	}
	if clock {
		row.ClockGaps = []clockGap{{CPU: 2, StartMs: 760, Ms: 55}}
	}
	row.fillLatency(gen)
	return row
}

func TestAPauseDoesNotMoveTheSteadyTail(t *testing.T) {
	var rows []Row
	for block := range 8 {
		rows = append(rows, pausedRow(block, "a", 0.9, block%2 == 0, block == 0), pausedRow(block, "b", 1.2, false, false))
	}
	if got := rows[0].Metrics["steady_p99_ms"]; math.Abs(got-0.9) > 1e-9 {
		t.Errorf("steady p99 %v", got)
	}
	report, err := PoolReport([]string{plantedSession(t, rows)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"| a | 8 | 4 | 160 | 4 | 1 | 0 |", "| b | 8 | 0 | 160 | 0 | 0 | 0 |", "| steady_p99_ms | a/b | 8 | 0.750"} {
		if !strings.Contains(report, want) {
			t.Errorf("the report lacks %q:\n%s", want, report)
		}
	}
}

func TestOldRowsHaveNoPauses(t *testing.T) {
	rows := []Row{latencyRow(0, "a", time.Millisecond), latencyRow(0, "b", time.Millisecond)}
	report, err := PoolReport([]string{plantedSession(t, rows)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(report, ", pauses") {
		t.Errorf("a report without windows speaks of pauses:\n%s", report)
	}
}

func TestClockNeedsItsCPU(t *testing.T) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip(err)
	}
	_, list, _ := strings.Cut(string(status), "Cpus_allowed_list:")
	list, _, _ = strings.Cut(list, "\n")
	allowed, err := parseCPUs(strings.TrimSpace(list))
	if err != nil {
		t.Fatal(err)
	}
	stop := watchClocks(allowed[:1])
	time.Sleep(50 * time.Millisecond)
	if _, ok := stop(); !ok {
		t.Error("no clock on a CPU of this process")
	}
	stop = watchClocks([]int{1 << 20})
	if _, ok := stop(); ok {
		t.Error("a clock on a CPU that does not exist")
	}
}

func TestClockThreadsLiveOnWithTheirCPUs(t *testing.T) {
	threads := func() map[string]string {
		dirs, err := filepath.Glob("/proc/self/task/*")
		if err != nil || len(dirs) == 0 {
			t.Skip("no threads in /proc")
		}
		cpus := map[string]string{}
		for _, dir := range dirs {
			status, _ := os.ReadFile(dir + "/status")
			_, list, _ := strings.Cut(string(status), "Cpus_allowed_list:")
			cpus[dir], _, _ = strings.Cut(strings.TrimSpace(list), "\n")
		}
		return cpus
	}
	allowed, err := parseCPUs(threads()["/proc/self/task/"+strconv.Itoa(os.Getpid())])
	if err != nil {
		t.Fatal(err)
	}
	stop := watchClocks(allowed)
	time.Sleep(20 * time.Millisecond)
	during := threads()
	stop()
	time.Sleep(20 * time.Millisecond)
	after := threads()
	for dir := range during {
		if got, err := parseCPUs(after[dir]); err != nil || !slices.Equal(got, allowed) {
			t.Errorf("thread %s had the CPUs %s and has %q now, not %v", filepath.Base(dir), during[dir], after[dir], allowed)
		}
	}
}

func TestClocksAreCountedWithAndWithoutAPause(t *testing.T) {
	row := pausedRow(0, "a", 0.9, true, false)
	row.ClockGaps = []clockGap{{CPU: 2, StartMs: 800, Ms: 9}, {CPU: 2, StartMs: 2600, Ms: 10}, {CPU: 2, StartMs: 3100, Ms: 9}}
	if got, want := pausesOf(row), (pauses{windows: 20, slow: 1, calmClock: 1}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
}
