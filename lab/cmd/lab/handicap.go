package main

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bench"
)

// The handicap burns a fixed amount of CPU per request. Its size in per cent
// depends on what a request costs today, so selftest sizes it from the A/A/A
// run and from this independent timing of the same loop.

// burnSecondsPerRound times the loop in handicaps/cpu-burn.patch on the vCPUs
// the proxy is pinned to.
func burnSecondsPerRound() (float64, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var old [16]uint64
	if err := affinity(syscall.SYS_SCHED_GETAFFINITY, &old); err != nil {
		return 0, err
	}
	defer func() { _ = affinity(syscall.SYS_SCHED_SETAFFINITY, &old) }()
	const rounds = 20_000_000
	var total time.Duration
	masks := []uint64{1 << 0, 1 << 2} // masks A and B at a one-vCPU budget
	for _, m := range masks {
		mask := [16]uint64{m}
		if err := affinity(syscall.SYS_SCHED_SETAFFINITY, &mask); err != nil {
			return 0, err
		}
		burn(rounds / 10) // settle on the vCPU first
		start := time.Now()
		burn(rounds)
		total += time.Since(start)
	}
	return total.Seconds() / float64(rounds*len(masks)), nil
}

func affinity(call uintptr, mask *[16]uint64) error {
	if _, _, e := syscall.RawSyscall(call, 0, unsafe.Sizeof(*mask), uintptr(unsafe.Pointer(mask))); e != 0 {
		return e
	}
	return nil
}

func burn(rounds int) uint64 {
	burn := uint64(0x9e3779b97f4a7c15)
	for range rounds {
		burn = burn*6364136223846793005 + 1442695040888963407
		burn ^= burn >> 29
	}
	if burn == 0xdeadbeefdeadbeef {
		panic("handicap burn")
	}
	return burn
}

// medianMetric is the median over a scenario's usable rows.
func medianMetric(rows []bench.Row, scenario, metric string) (float64, error) {
	var vals []float64
	for _, r := range rows {
		if v, ok := r.Metrics[metric]; ok && r.Scenario == scenario && r.Valid && !r.Discarded {
			vals = append(vals, v)
		}
	}
	if len(vals) == 0 {
		return 0, fmt.Errorf("no usable %s/%s rows", scenario, metric)
	}
	slices.Sort(vals)
	return vals[len(vals)/2], nil
}

// sizedHandicap writes the patch with a loop long enough to add pct per cent
// to a request that costs cpuPer1k seconds per thousand.
func sizedHandicap(patch, dir string, pct int, cpuPer1k, secondsPerRound float64) (string, int, error) {
	tmpl, err := os.ReadFile(patch)
	if err != nil {
		return "", 0, err
	}
	rounds := int(math.Round(float64(pct) / 100 * cpuPer1k / 1000 / secondsPerRound))
	if rounds < 1 {
		return "", 0, fmt.Errorf("calibration gave %d burn rounds for +%d%%", rounds, pct)
	}
	out := filepath.Join(dir, fmt.Sprintf("cpu-%d.patch", pct))
	return out, rounds, os.WriteFile(out, bytes.ReplaceAll(tmpl, []byte("HANDICAP_ROUNDS"), []byte(strconv.Itoa(rounds))), 0o644)
}
