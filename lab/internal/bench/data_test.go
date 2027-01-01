package bench

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func TestDataRatesWithoutAProxy(t *testing.T) {
	root, err := findRoot()
	if err != nil {
		t.Fatal(err)
	}
	loadgen, upstreamd, err := BuildHelpers(context.Background(), root, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	up, err := startUpstreamd(context.Background(), upstreamd, "0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = up.stop() }()
	opts := Options{Budget: 1, FixedRunDuration: 100 * time.Millisecond}
	r := &runner{kdc: &env.KDC{}, cpus: helperCPUs{"0", "0", "0", "0", true}, up: up, loadgenBin: loadgen, opts: opts}
	for _, sc := range []string{"S3down", "S3up", "S3both", "S4down", "S4up", "S4both"} {
		row := r.runData(t.Context(), sc, Direct(), opts, "A", 0, 0)
		if !row.Valid || row.Metrics["gib_per_s"] <= 0 {
			t.Errorf("%s: %s, %v", sc, row.InvalidReason, row.Metrics)
		}
		_, down := row.Metrics["down_gib_per_s"]
		_, upwards := row.Metrics["up_gib_per_s"]
		if both := strings.HasSuffix(sc, "both"); down != both || upwards != both {
			t.Errorf("%s: %v", sc, row.Metrics)
		}
	}
}

func TestReportNamesTheLimit(t *testing.T) {
	row := func(name string, rate, proxy float64) Row {
		return Row{Scenario: "S1max", Contestant: name, Valid: true, Metrics: map[string]float64{"throughput_rps": rate}, ProxyCPUShare: proxy, GenCPUShare: 0.5, UpstreamShare: 0.4}
	}
	rows := []Row{row("busy", 50, 0.98), row("waits", 90, 0.7), row(DirectName, 100, 0)}
	var b strings.Builder
	renderCeiling(&b, "S1max", Options{Contestants: []Contestant{{Name: "busy"}, {Name: "waits"}, Direct()}}, rows)
	for _, want := range []string{"| busy | 50% | 98% | 50% | 40% | the proxy |", "| waits | 90% | 70% | 50% | 40% | not the proxy |"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in\n%s", want, b.String())
		}
	}
	b.Reset()
	renderCeiling(&b, "S1max", Options{Contestants: []Contestant{{Name: "busy"}}}, rows[:1])
	if want := "| busy | - | 98% |"; !strings.Contains(b.String(), want) {
		t.Errorf("no %q in\n%s", want, b.String())
	}
}
