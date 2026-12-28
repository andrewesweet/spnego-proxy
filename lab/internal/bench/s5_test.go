package bench

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func TestS5ActiveReadingCatchesPayloadAllocation(t *testing.T) {
	t.Setenv("LAB_GENERATOR_CPUS", "2")
	t.Setenv("LAB_UPSTREAM_CPUS", "1")
	root, err := findRoot()
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	loadgen, upstreamd, err := BuildHelpers(context.Background(), root, binDir)
	if err != nil {
		t.Fatal(err)
	}
	cpus, err := findHelperCPUs()
	if err != nil {
		t.Fatal(err)
	}
	up, err := startUpstreamd(context.Background(), upstreamd, cpus.upstream)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = up.stop() }()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := &runner{
		kdc:          &env.KDC{},
		cpus:         cpus,
		up:           up,
		loadgenBin:   loadgen,
		upstreamdBin: upstreamd,
		opts: Options{
			Budget:   1,
			S5Stages: []int{8},
			S5Hold:   40 * time.Millisecond,
		},
	}
	c := Contestant{
		Name: "fake",
		Bin:  filepath.Clean(exe),
		Env:  map[string]string{"LAB_FAKE_PROXY": "1", "LAB_FAKE_ALLOC": "1"},
	}
	// Test the memory readings without depending on TCP timeouts and
	// listen overflows elsewhere in the same network namespace.
	sample := func() otherCPUSample { return otherCPUSample{} }
	row := r.runS5(t.Context(), c, 1, "A", 0, 0, sample)
	if !row.Valid {
		t.Fatalf("S5 row invalid: %s", row.InvalidReason)
	}
	idle, okIdle := row.Metrics["idle_pss_mib"]
	active, okActive := row.Metrics["active_pss_mib"]
	if !okIdle || !okActive {
		t.Fatalf("missing idle/active metrics: idle=%v active=%v metrics=%v", okIdle, okActive, row.Metrics)
	}
	if active-idle < 4 {
		t.Fatalf("active %.2f MiB did not catch the 16 MiB payload allocation over idle %.2f MiB", active, idle)
	}
}
