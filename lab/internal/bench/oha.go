package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

// OhaComparison is the S1 generation cross-check against oha.
type OhaComparison struct {
	Conns        int       `json:"conns"`
	OhaRPS       float64   `json:"oha_rps"`
	GenRPS       float64   `json:"gen_rps"`
	OhaP50Ms     float64   `json:"oha_p50_ms"`
	GenP50Ms     float64   `json:"gen_p50_ms"`
	RateDiffPct  float64   `json:"rate_diff_pct"`
	P50DiffPct   float64   `json:"p50_diff_pct"`
	OhaStatus200 int64     `json:"oha_status_200"`
	OhaErrors    int64     `json:"oha_errors"`
	Duration     float64   `json:"duration_seconds"`
	Pairs        int       `json:"pairs"`
	GenP50All    []float64 `json:"gen_p50_all_ms"`
	OhaP50All    []float64 `json:"oha_p50_all_ms"`
	GenRPSAll    []float64 `json:"gen_rps_all"`
	OhaRPSAll    []float64 `json:"oha_rps_all"`
}

type ohaJSON struct {
	Metrics struct {
		SuccessRate    float64 `json:"success_rate"`
		RequestsPerSec float64 `json:"requests_per_sec"`
		LatencyMS      struct {
			P50 float64 `json:"p50"`
			P99 float64 `json:"p99"`
		} `json:"latency_ms"`
	} `json:"metrics"`
	StatusCodeDistribution map[string]int64 `json:"statusCodeDistribution"`
	ErrorDistribution      map[string]int64 `json:"errorDistribution"`
}

func findOha() (string, error) {
	if p, err := exec.LookPath("oha"); err == nil {
		return p, nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		cand := filepath.Join(home, ".local", "bin", "oha")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, nil
		}
	}
	return "", fmt.Errorf("oha not found in PATH or ~/.local/bin")
}

func medianOf(v []float64) float64 {
	cp := append([]float64(nil), v...)
	sort.Float64s(cp)
	n := len(cp)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

func (r *runner) runGenS1Once(ctx context.Context, c Contestant, budget, conns int, duration time.Duration) (rps, p50 float64, err error) {
	cfg := load.Config{
		Mode:           load.ModeS1,
		Duration:       duration,
		Conns:          conns,
		BodySize:       1024,
		Timeout:        5 * time.Second,
		Drain:          2 * time.Second,
		Lead:           20 * time.Millisecond,
		QueueCap:       64,
		WarmupRequests: 1,
		Seed:           1,
		SetGC:          true,
		GCPercent:      -1,
	}
	m, err := r.measure(ctx, c, budget, "A", measureOpts{cfg: cfg, warmup: 20})
	if err != nil {
		return 0, 0, err
	}
	if m.gen == nil {
		return 0, 0, fmt.Errorf("generator produced no result")
	}
	gen := m.gen
	if gen.Errors.Total() != 0 || gen.Success != gen.Scheduled || gen.Missed != 0 || gen.Unfinished != 0 || gen.WarmupErrors != 0 {
		return 0, 0, fmt.Errorf("generator invalid at %d connections: success=%d/%d errors=%+v missed=%d unfinished=%d warmup_errors=%d",
			conns, gen.Success, gen.Scheduled, gen.Errors, gen.Missed, gen.Unfinished, gen.WarmupErrors)
	}
	return gen.ThroughputRPS, gen.Latency.P50Ms, nil
}

func (r *runner) runOhaS1Once(ctx context.Context, ohaBin string, c Contestant, budget, conns int, duration time.Duration) (rps, p50 float64, status200, errs int64, err error) {
	_, lim := limitsFor(budget, "A")
	pctx := ctx
	if len(c.Env) > 0 {
		pctx = env.WithEnv(ctx, c.Env)
	}
	proxy, err := env.StartProxy(pctx, c.Bin, r.kdc, r.up.addr, lim)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer r.end(proxy)
	if err := warmupProxy(ctx, proxy.Addr, 20); err != nil {
		return 0, 0, 0, 0, fmt.Errorf("oha warm-up: %w", err)
	}
	args := []string{
		"-c", r.cpus.generator, ohaBin,
		"-z", duration.String(),
		"-c", strconv.Itoa(conns),
		"--no-tui",
		"--output-format", "json",
		"--worker-threads", "1",
		"-x", "http://" + proxy.Addr,
		"http://127.0.0.1:1/bytes/1024?seed=1",
	}
	octx, cancel := context.WithTimeout(ctx, duration+30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(octx, "taskset", args...)
	var envList []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == "NO_PROXY" || name == "no_proxy" || name == "HTTP_PROXY" || name == "http_proxy" || name == "HTTPS_PROXY" || name == "https_proxy" {
			continue
		}
		envList = append(envList, kv)
	}
	cmd.Env = envList
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return 0, 0, 0, 0, fmt.Errorf("oha failed: %w: stderr=%s stdout=%s", err, strings.TrimSpace(stderr.String()), strings.TrimSpace(stdout.String()))
	}
	var parsed ohaJSON
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &parsed); err != nil {
		return 0, 0, 0, 0, fmt.Errorf("parse oha json: %w: %s", err, strings.TrimSpace(stdout.String()))
	}
	if parsed.Metrics.RequestsPerSec <= 0 || parsed.Metrics.LatencyMS.P50 <= 0 {
		return 0, 0, 0, 0, fmt.Errorf("oha returned no usable metrics: %s", strings.TrimSpace(stdout.String()))
	}
	for _, n := range parsed.ErrorDistribution {
		errs += n
	}
	return parsed.Metrics.RequestsPerSec, parsed.Metrics.LatencyMS.P50, parsed.StatusCodeDistribution["200"], errs, nil
}

// CheckS1Oha compares our generator with oha in closed loop, where the proxy
// sets the pace. At a fixed rate oha releases requests in bunches on its 1 ms
// timer and they queue at the proxy, so the two would measure different loads.
// oha gets one thread because Go's network poller also wakes on one: waking
// four client threads costs the proxy about 6 us more per request.
// Both go through fresh Go proxy processes under mask A. It runs three alternating
// pairs and compares medians so a shared-host stall on one side cannot decide
// the result on its own.
func CheckS1Oha(ctx context.Context, root string, c Contestant, loadgenBin, upstreamdBin string, budget, conns int, duration time.Duration) (*OhaComparison, error) {
	ohaBin, err := findOha()
	if err != nil {
		return nil, err
	}
	cpus, err := findHelperCPUs()
	if err != nil {
		return nil, err
	}
	up, err := startUpstreamd(ctx, upstreamdBin, cpus.upstream)
	if err != nil {
		return nil, err
	}
	defer func() { _ = up.stop() }()
	kdc, err := env.StartKDC(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = kdc.Stop() }()
	revision, versions := collectVersions(ctx, root)
	r := &runner{
		kdc: kdc, cpus: cpus, up: up, loadgenBin: loadgenBin, upstreamdBin: upstreamdBin,
		root: root, revision: revision, versions: versions,
		opts: Options{Budget: budget},
	}
	cmp := &OhaComparison{Conns: conns, Duration: duration.Seconds(), Pairs: 3}
	for pair := 0; pair < cmp.Pairs; pair++ {
		if pair%2 == 0 {
			grps, gp50, gerr := r.runGenS1Once(ctx, c, budget, conns, duration)
			if gerr != nil {
				return nil, gerr
			}
			cmp.GenRPSAll = append(cmp.GenRPSAll, grps)
			cmp.GenP50All = append(cmp.GenP50All, gp50)
			orps, op50, o200, oerrs, oerr := r.runOhaS1Once(ctx, ohaBin, c, budget, conns, duration)
			if oerr != nil {
				return nil, oerr
			}
			cmp.OhaRPSAll = append(cmp.OhaRPSAll, orps)
			cmp.OhaP50All = append(cmp.OhaP50All, op50)
			cmp.OhaStatus200 += o200
			cmp.OhaErrors += oerrs
		} else {
			orps, op50, o200, oerrs, oerr := r.runOhaS1Once(ctx, ohaBin, c, budget, conns, duration)
			if oerr != nil {
				return nil, oerr
			}
			cmp.OhaRPSAll = append(cmp.OhaRPSAll, orps)
			cmp.OhaP50All = append(cmp.OhaP50All, op50)
			cmp.OhaStatus200 += o200
			cmp.OhaErrors += oerrs
			grps, gp50, gerr := r.runGenS1Once(ctx, c, budget, conns, duration)
			if gerr != nil {
				return nil, gerr
			}
			cmp.GenRPSAll = append(cmp.GenRPSAll, grps)
			cmp.GenP50All = append(cmp.GenP50All, gp50)
		}
	}
	cmp.GenRPS = medianOf(cmp.GenRPSAll)
	cmp.OhaRPS = medianOf(cmp.OhaRPSAll)
	cmp.GenP50Ms = medianOf(cmp.GenP50All)
	cmp.OhaP50Ms = medianOf(cmp.OhaP50All)
	cmp.RateDiffPct = (cmp.GenRPS - cmp.OhaRPS) / cmp.OhaRPS * 100
	cmp.P50DiffPct = (cmp.GenP50Ms - cmp.OhaP50Ms) / cmp.OhaP50Ms * 100
	return cmp, nil
}
