package bench

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

// latencyRow plants 1,000 requests of which every 500th takes ten times as long as the others.
func latencyRow(block int, name string, usual time.Duration) Row {
	var h load.Histogram
	for i := range 1000 {
		d := usual + time.Duration(i+block)*time.Nanosecond
		if i%500 == 0 {
			d *= 10
		}
		h.Add(d)
	}
	gen := &load.Result{Latency: h.Summary(), Buckets: h.Buckets()}
	row := Row{Scenario: "S2light", Block: block, Contestant: name, Budget: 1, Rate: 200, GitRevision: "r1", Valid: true, Metrics: map[string]float64{"p50_ms": gen.Latency.P50Ms, "p99_ms": gen.Latency.P99Ms}}
	row.fillLatency(gen)
	return row
}

func TestReportSplitsLatencyIntoLabAndProxy(t *testing.T) {
	var rows []Row
	for block := range 8 {
		rows = append(rows, latencyRow(block, "a", 3*time.Millisecond), latencyRow(block, "b", 2*time.Millisecond), latencyRow(block, DirectName, time.Millisecond))
	}
	if _, ok := rows[0].Metrics["p999_ms"]; ok {
		t.Error("a run of 1,000 requests has a p99.9 of its own")
	}
	slow := latencyRow(0, "b", 50*time.Millisecond)
	slow.Discarded = true
	report, err := PoolReport([]string{plantedSession(t, append(rows, slow))}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"| a | 8 | 8000 | 8 | 3.0",
		"| a | 2.005 [2.005, 2.005] |",
		"| b | 1",
		"| a/b | 8 | 1.5",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if strings.Contains(report, "a/"+DirectName) || strings.Contains(report, DirectName+"/") {
		t.Error("the entry without a proxy was compared without being asked for")
	}
	if t.Failed() {
		t.Log(report)
	}
}

func TestDirectIsComparedOnlyOnRequest(t *testing.T) {
	p := &pool{opts: Options{Blocks: 1, Budget: 1, Scenarios: []string{"S2max"}, Contestants: []Contestant{{Name: "a"}, Direct()}},
		rows: []Row{{Scenario: "S2max", Contestant: "a", Valid: true, Metrics: map[string]float64{"tunnels_per_s": 1}}, {Scenario: "S2max", Contestant: DirectName, Valid: true, Metrics: map[string]float64{"tunnels_per_s": 4}}}}
	for _, asked := range []bool{false, true} {
		if asked {
			p.opts.Pairs = [][2]string{{"a", DirectName}}
		}
		got, err := p.compare()
		if err != nil {
			t.Fatal(err)
		}
		if (len(got.Results) == 1) != asked {
			t.Errorf("asked %t: %+v", asked, got.Results)
		}
	}
}

func TestDirectIsComparedAfterTheRace(t *testing.T) {
	var rows []Row
	for block := range 8 {
		rows = append(rows, latencyRow(block, "a", 3*time.Millisecond), latencyRow(block, DirectName, time.Millisecond))
	}
	dir := plantedSession(t, rows)
	text, err := Report([]string{"p=" + dir}, ReportOptions{Pair: [2]string{"a", DirectName}, Metrics: []string{"p/" + rows[0].Scenario + "/p50_ms"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"| p/S2light/p50_ms | lower | 8 | 3.0", "S2light=200 tunnels/s"} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q:\n%s", want, text)
		}
	}
}

func TestTwoRowsOfDirectForOneBlock(t *testing.T) {
	rows := []Row{latencyRow(0, "a", time.Millisecond), latencyRow(0, "b", time.Millisecond), latencyRow(0, DirectName, time.Millisecond), latencyRow(0, DirectName, time.Millisecond)}
	if _, err := PoolReport([]string{plantedSession(t, rows)}, nil); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("got %v", err)
	}
}

func TestLoadsAreRisingAndComplete(t *testing.T) {
	for _, tc := range []struct {
		scenario string
		loads    []float64
		ok       bool
	}{
		{"S1mid", []float64{1, 2, 3}, true},
		{"S1mid", nil, false},
		{"S1mid", []float64{1, 2}, false},
		{"S1mid", []float64{1, 3, 2}, false},
		{"S1mid", []float64{0, 1, 2}, false},
		{"S1mid", []float64{1, math.NaN(), 2}, false},
		{"S1mid", []float64{1, 2, math.Inf(1)}, false},
		{"S1", nil, true},
	} {
		if err := checkLoads(Options{Scenarios: []string{tc.scenario}, Loads: map[string][]float64{"S1": tc.loads}}); (err == nil) != tc.ok {
			t.Errorf("%s with %v: %v", tc.scenario, tc.loads, err)
		}
	}
	if err := checkLoads(Options{Scenarios: []string{"S2high"}, Loads: map[string][]float64{"S1": {1, 2, 3}}}); err == nil {
		t.Error("S2high took the loads of S1")
	}
}
