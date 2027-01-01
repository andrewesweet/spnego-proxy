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
	r := &runner{kdc: &env.KDC{}, cpus: helperCPUs{"0", "0", "0", "0"}, up: up, loadgenBin: loadgen, opts: opts}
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
