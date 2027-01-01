package bench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
	"github.com/andrewesweet/spnego-proxy/lab/internal/stats"
)

var scenarioMetrics = map[string][]string{
	"S1":      {"cpu_per_1k", "p50_ms", "p99_ms"},
	"S1max":   {"throughput_rps"},
	"S1wrk":   {"throughput_rps"},
	"S1bulk":  {"p50_ms", "p99_ms", "p999_ms", "p99_minus_p50_ms"},
	"S2":      {"cpu_ms_per_tunnel", "p50_ms", "p99_ms"},
	"S2max":   {"tunnels_per_s"},
	"S1light": {"p50_ms", "p99_ms", "p999_ms", "p99_minus_p50_ms"},
	"S1mid":   {"p50_ms", "p99_ms", "p999_ms", "p99_minus_p50_ms"},
	"S1high":  {"p50_ms", "p99_ms", "p999_ms", "p99_minus_p50_ms"},
	// At a light load a run has too few tunnels for a p99.9 of its own.
	"S2light": {"p50_ms", "p99_ms", "p99_minus_p50_ms"},
	"S2mid":   {"p50_ms", "p99_ms", "p999_ms", "p99_minus_p50_ms"},
	"S2high":  {"p50_ms", "p99_ms", "p999_ms", "p99_minus_p50_ms"},
	"S3":      {"download_cpu_sec_per_gib", "upload_cpu_sec_per_gib"},
	"S3down":  {"gib_per_s"},
	"S3up":    {"gib_per_s"},
	"S3both":  {"gib_per_s"},
	"S4":      {"cpu_sec_per_gib", "gib_per_s"},
	"S4down":  {"gib_per_s"},
	"S4up":    {"gib_per_s"},
	"S4both":  {"gib_per_s"},
	"S5":      {"idle_cgroup_mib", "active_cgroup_mib"},
	"S5burst": {"last_open_ms", "open_p99_ms", "listen_overflows"},
	"S6":      {"p99_ms"},
	"S7":      {"goodput_2x_share", "recovery_ms"},
	"S8":      {"startup_ms"},
}

var scenarioVersions = map[string]int{"S2": 2, "S3": 2, "S4": 2, "S7": 3}

var diagnosticMetrics = map[string][]string{
	"S1":      {"lab_cpu_per_1k"},
	"S2":      {"lab_cpu_ms_per_tunnel"},
	"S2max":   {"cpu_ms_per_tunnel"},
	"S1light": {"steady_p50_ms", "steady_p90_ms", "steady_p99_ms", "p90_ms", "max_ms"},
	"S1mid":   {"steady_p50_ms", "steady_p90_ms", "steady_p99_ms", "p90_ms", "max_ms"},
	"S1high":  {"steady_p50_ms", "steady_p90_ms", "steady_p99_ms", "p90_ms", "max_ms"},
	"S2light": {"steady_p50_ms", "steady_p90_ms", "steady_p99_ms", "p90_ms", "max_ms"},
	"S2mid":   {"steady_p50_ms", "steady_p90_ms", "steady_p99_ms", "p90_ms", "max_ms"},
	"S2high":  {"steady_p50_ms", "steady_p90_ms", "steady_p99_ms", "p90_ms", "max_ms"},
	"S3":      {"download_gib_per_s", "upload_gib_per_s", "download_lab_cpu_sec_per_gib", "upload_lab_cpu_sec_per_gib"},
	"S1bulk":  {"p90_ms", "max_ms", "lab_p50_ms", "lab_p99_ms", "lab_p999_ms", "bulk_gib_per_s"},
	"S3down":  {"cpu_sec_per_gib"},
	"S3up":    {"cpu_sec_per_gib"},
	"S3both":  {"down_gib_per_s", "up_gib_per_s", "cpu_sec_per_gib"},
	"S4":      {transferSeconds, "lab_cpu_sec_per_gib"},
	"S4down":  {"cpu_sec_per_gib"},
	"S4up":    {"cpu_sec_per_gib"},
	"S4both":  {"down_gib_per_s", "up_gib_per_s", "cpu_sec_per_gib"},
	"S5":      {"idle_pss_mib", "active_pss_mib", "baseline_pss_mib", "idle_rss_mib", "active_rss_mib", "after_pss_mib", "pss_bytes_per_tunnel", "cgroup_bytes_per_tunnel", "threads", "echo_p50_ms", "echo_p99_ms"},
	"S5burst": {"open_p50_ms"},
	"S6":      {"proxy_peak_mib"},
	"S7":      {"goodput_2x", "p99_2x_ms", "goodput_0.5x_rps", "never_recovered"},
	"S8":      {"shutdown_idle_ms", "shutdown_loaded_ms"},
}

const transferSeconds = "transfer_s"

var steadyMetrics = []string{"steady_p50_ms", "steady_p90_ms", "steady_p99_ms"}

var pairedDiagnostics = map[string][]string{
	"S1bulk":  {"bulk_gib_per_s"},
	"S1light": steadyMetrics,
	"S1mid":   steadyMetrics,
	"S1high":  steadyMetrics,
	"S2light": steadyMetrics,
	"S2mid":   steadyMetrics,
	"S2high":  steadyMetrics,
	"S4":      {transferSeconds},
	"S5":      {"idle_pss_mib", "active_pss_mib", "echo_p50_ms"},
}

var (
	twoCoreClaims      = map[string][]string{"S4": {transferSeconds}}
	twoCoreDiagnostics = map[string][]string{"S4": {"cpu_sec_per_gib", "gib_per_s", "lab_cpu_sec_per_gib"}}
	twoCorePaired      = map[string][]string{"S4": {"cpu_sec_per_gib"}}
)

func metricsFor(scenario string, budget int, always, twoCores map[string][]string) []string {
	if other, ok := twoCores[scenario]; ok && budget == 2 {
		return other
	}
	return always[scenario]
}

func claimMetrics(scenario string, budget int) []string {
	return metricsFor(scenario, budget, scenarioMetrics, twoCoreClaims)
}

func pairedMetrics(scenario string, budget int) []string {
	return metricsFor(scenario, budget, pairedDiagnostics, twoCorePaired)
}

func ClaimCount(scenarios ...string) int {
	n := 0
	for _, sc := range scenarios {
		n += len(claimMetrics(sc, 1))
	}
	return n
}

func reportMetrics(scenario string, budget int) []string {
	return slices.Concat(claimMetrics(scenario, budget), metricsFor(scenario, budget, diagnosticMetrics, twoCoreDiagnostics))
}

func higherBetterMetric(metric string) bool {
	switch metric {
	case "throughput_rps", "tunnels_per_s", "gib_per_s", "bulk_gib_per_s", "down_gib_per_s", "up_gib_per_s", "download_gib_per_s", "upload_gib_per_s", "goodput_2x", "goodput_2x_share", "goodput_0.5x_rps":
		return true
	default:
		return false
	}
}

func metricMargin(metric string) float64 {
	if strings.Contains(metric, "p99") {
		return 0.25
	}
	return 0.10
}

type blockPlan struct {
	Order []string
	Mask  string
}

func planBlocks(names []string, blocks int, rng *rand.Rand) []blockPlan {
	k := len(names)
	first := make([]int, k)
	for i := range first {
		if i%2 == 1 {
			first[i] = (i + 1) / 2
		} else {
			first[i] = (k - i/2) % k
		}
	}
	var out []blockPlan
	for len(out) < blocks {
		label := rng.Perm(k)
		var square [][]string
		for shift := range k {
			row := make([]string, k)
			for i, v := range first {
				row[i] = names[label[(v+shift)%k]]
			}
			square = append(square, row)
			if k%2 == 1 && k > 1 {
				back := slices.Clone(row)
				slices.Reverse(back)
				square = append(square, back)
			}
		}
		rng.Shuffle(len(square), func(i, j int) { square[i], square[j] = square[j], square[i] })
		swap := rng.Intn(2)
		for pass := range 2 {
			for i, order := range square {
				out = append(out, blockPlan{order, []string{"A", "B"}[(i+pass+swap)%2]})
			}
		}
	}
	return out[:blocks]
}

func writeJSONLine(f *os.File, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = f.Write(b)
	return err
}

func Run(ctx context.Context, opts Options) (*Summary, error) {
	opts.defaults()
	if len(opts.Contestants) == 0 {
		return nil, fmt.Errorf("bench: no contestants")
	}
	if err := Check(opts); err != nil {
		return nil, fmt.Errorf("bench: %w", err)
	}
	cpus, err := findHelperCPUs()
	if err != nil {
		return nil, fmt.Errorf("bench: %w", err)
	}
	seenNames := map[string]bool{}
	for _, c := range opts.Contestants {
		if c.Name == "" || c.Bin == "" && !c.direct() {
			return nil, fmt.Errorf("bench: contestant missing name or binary")
		}
		if seenNames[c.Name] {
			return nil, fmt.Errorf("bench: duplicate contestant %q", c.Name)
		}
		seenNames[c.Name] = true
	}
	root := opts.Root
	if root == "" {
		var err error
		root, err = findRoot()
		if err != nil {
			return nil, err
		}
	}
	cleanupBins := false
	binDir := ""
	if opts.LoadgenBin == "" || opts.UpstreamdBin == "" {
		var err error
		binDir, err = os.MkdirTemp("", "opencode-lab-bin-")
		if err != nil {
			return nil, err
		}
		cleanupBins = true
		lg, ud, err := BuildHelpers(ctx, root, binDir)
		if err != nil {
			_ = os.RemoveAll(binDir)
			return nil, err
		}
		if opts.LoadgenBin == "" {
			opts.LoadgenBin = lg
		}
		if opts.UpstreamdBin == "" {
			opts.UpstreamdBin = ud
		}
	}
	if cleanupBins {
		defer os.RemoveAll(binDir)
	}
	if opts.WorkDir == "" {
		base := filepath.Join(root, "lab", "results")
		stamp := time.Now().UTC().Format("20060102-150405")
		dir := filepath.Join(base, stamp)
		for i := 2; ; i++ {
			if _, err := os.Stat(dir); os.IsNotExist(err) {
				break
			}
			dir = filepath.Join(base, fmt.Sprintf("%s-%d", stamp, i))
		}
		opts.WorkDir = dir
	}
	if err := os.MkdirAll(opts.WorkDir, 0o755); err != nil {
		return nil, err
	}
	if err := writePlan(opts); err != nil {
		return nil, err
	}
	rowsPath := filepath.Join(opts.WorkDir, "rows.jsonl")
	capPath := filepath.Join(opts.WorkDir, "capacity.jsonl")
	reportPath := filepath.Join(opts.WorkDir, "report.md")
	rowsFile, err := os.Create(rowsPath)
	if err != nil {
		return nil, err
	}
	defer rowsFile.Close()
	capFile, err := os.Create(capPath)
	if err != nil {
		return nil, err
	}
	defer capFile.Close()

	wrkFile := filepath.Join(opts.WorkDir, "wrk.lua")
	if err := os.WriteFile(wrkFile, []byte(wrkScript), 0o644); err != nil {
		return nil, err
	}

	revision, versions := collectVersions(ctx, root, opts.Contestants...)
	if opts.HelperTree != "" {
		revision += "; generator and upstream from " + opts.HelperTree
	}
	r := &runner{
		root:         root,
		cpus:         cpus,
		revision:     revision,
		versions:     versions,
		opts:         opts,
		loadgenBin:   opts.LoadgenBin,
		upstreamdBin: opts.UpstreamdBin,
		wrkScript:    wrkFile,
	}
	r.upstreams = map[string]*upstreamProc{}
	for _, sc := range append([]string{""}, opts.Scenarios...) {
		key, list := upstreamFor(cpus, sc)
		if r.upstreams[key] != nil {
			continue
		}
		var environ []string
		if sc == "S1bulk" {
			environ = []string{fmt.Sprintf("GOMAXPROCS=%d", besideProcs)}
		}
		up, err := startUpstreamd(ctx, opts.UpstreamdBin, list, environ...)
		if err != nil {
			return nil, err
		}
		defer func() { _ = up.stop() }()
		r.upstreams[key] = up
	}
	key, _ := upstreamFor(cpus, "")
	r.up = r.upstreams[key]
	kdc, err := env.StartKDC(ctx)
	if err != nil {
		return nil, err
	}
	r.kdc = kdc
	defer func() { _ = kdc.Stop() }()

	if _, err := os.Stat(windowsPowerShellPath); err == nil {
		win, note := startWindowsSampler(ctx)
		if win != nil {
			r.win = win
			defer win.stop()
		} else {
			r.winNote = note
		}
	} else {
		r.winNote = "powershell.exe absent"
	}

	if slices.ContainsFunc(opts.Scenarios, needsManyPorts) {
		binds, err := timeBinds(bindProbes)
		if err != nil {
			return nil, fmt.Errorf("time of a bind(): %w", err)
		}
		r.sources, r.bindMs = sourcesFor(binds)
		r.progressf("one bind() takes %.3f ms: new tunnels come from %d of the loopback addresses", r.bindMs, r.sources)
	}

	scenarioSet := map[string]bool{}
	for _, sc := range opts.Scenarios {
		scenarioSet[sc] = true
	}
	fixedRate := func(sc string) float64 {
		if opts.FixedRates == nil {
			return 0
		}
		return opts.FixedRates[sc]
	}
	var allTrials []CapacityTrial
	findCaps := func(sc string) (map[string]float64, float64, error) {
		if opts.SkipCapacity {
			return nil, 0, fmt.Errorf("bench: %s needs a fixed rate or capacity search", sc)
		}
		caps := map[string]float64{}
		slowest := math.Inf(1)
		for _, c := range opts.proxies() {
			rate, trials, err := r.findCapacity(ctx, sc, c, opts.Budget)
			for _, tr := range trials {
				_ = writeJSONLine(capFile, tr)
				allTrials = append(allTrials, tr)
			}
			if err != nil {
				return nil, 0, err
			}
			caps[c.Name] = rate
			if rate < slowest {
				slowest = rate
			}
		}
		return caps, slowest, nil
	}
	rates := map[string]float64{}
	capacities := map[string]map[string]float64{}
	for name, l := range loadLevels {
		if scenarioSet[name] {
			rates[name] = opts.Loads[l.of][l.index]
		}
	}
	needS1Cap := false
	if scenarioSet["S1"] && fixedRate("S1") <= 0 {
		needS1Cap = true
	}
	if scenarioSet["S6"] && fixedRate("S1") <= 0 {
		needS1Cap = true
	}
	var s1Caps map[string]float64
	var s1Slowest float64
	if needS1Cap {
		caps, slowest, err := findCaps("S1")
		if err != nil {
			return nil, err
		}
		s1Caps, s1Slowest = caps, slowest
		capacities["S1"] = caps
		if scenarioSet["S1"] && fixedRate("S1") <= 0 {
			rates["S1"] = 0.5 * slowest
			r.progressf("fixed S1 rate %.0f req/s (slowest capacity %.0f)", rates["S1"], slowest)
		}
	}
	if scenarioSet["S1"] && fixedRate("S1") > 0 {
		rates["S1"] = fixedRate("S1")
	}
	if scenarioSet["S2"] {
		if fixedRate("S2") > 0 {
			rates["S2"] = fixedRate("S2")
		} else {
			caps, slowest, err := findCaps("S2")
			if err != nil {
				return nil, err
			}
			capacities["S2"] = caps
			rates["S2"] = 0.5 * slowest
			r.progressf("fixed S2 rate %.0f req/s (slowest capacity %.0f)", rates["S2"], slowest)
		}
	}
	if scenarioSet["S6"] {
		if fixedRate("S1") > 0 {
			rates["S6"] = fixedRate("S1")
		} else {
			rates["S6"] = 0.5 * s1Slowest
		}
		if s1Caps != nil {
			capacities["S6"] = s1Caps
		}
	}
	if scenarioSet["S7"] {
		capacities["S7"] = map[string]float64{}
		for _, c := range opts.proxies() {
			rate, err := r.findSaturation(ctx, c)
			if err != nil {
				return nil, err
			}
			capacities["S7"][c.Name] = rate
			r.progressf("S7 %s saturates at %.0f req/s", c.Name, rate)
		}
	}

	byName := map[string]Contestant{}
	for _, c := range opts.Contestants {
		byName[c.Name] = c
	}
	rng := rand.New(rand.NewSource(opts.OrderSeed))
	var allRows []Row
	invalid := 0
	for _, sc := range opts.Scenarios {
		for block, plan := range planBlocks(contestantNames(opts.runners(sc)), opts.Blocks, rng) {
			order, mask := plan.Order, plan.Mask
			for attempt := 0; ; attempt++ {
				if err := handOver(ctx, opts.Between, handOverWait); err != nil {
					return nil, err
				}
				rows := make([]Row, 0, len(order))
				rerun, other, drops, freed, pressures := false, 0.0, int64(0), int64(0), int64(0)
				for pos, name := range order {
					rate := rates[sc]
					if sc == "S7" {
						rate = capacities["S7"][name]
					}
					for _, row := range repeatHits(func() Row { return r.runScenario(ctx, sc, byName[name], opts, mask, rate, block, pos) }) {
						row.Attempt = attempt
						rerun = rerun || row.disturbed() && !opts.Unlocked
						other = max(other, row.OtherCPUCores)
						drops += row.CacheDrops
						freed += row.ReclaimedPages
						pressures += row.TCPPressures
						rows = append(rows, row)
					}
				}
				for _, row := range rows {
					hit := row.Discarded
					row.Discarded = hit || rerun
					status := "valid"
					if !row.Valid {
						status = "INVALID: " + row.InvalidReason
						if !row.Discarded {
							invalid++
						}
					}
					if hit {
						status += fmt.Sprintf(" REPEATED, others used %.2f CPU s in the guest", row.OtherCPUSeconds)
					}
					if rerun {
						status += fmt.Sprintf(" DISCARD block, other_cpu=%.2f cache_drops=%d reclaimed_pages=%d tcp_pressures=%d", other, drops, freed, pressures)
					}
					allRows = append(allRows, row)
					if err := writeJSONLine(rowsFile, row); err != nil {
						return nil, err
					}
					r.progressf("%s block=%d %s %s %s", sc, block, row.Contestant, status, rowSummary(row))
				}
				if !rerun || attempt == maxBlockReruns {
					break
				}
				if err := r.waitForCalm(ctx); err != nil {
					return nil, err
				}
			}
		}
	}
	_ = rowsFile.Sync()
	_ = capFile.Sync()

	winInfo := windowsReport{Watched: r.win != nil, Note: r.winNote}
	if r.win != nil {
		winInfo.SamplerCPU, winInfo.SamplerWall = r.win.totalCPU()
	}
	var comparison, diagnostics *stats.Comparison
	all := &pool{rows: allRows, opts: opts}
	if !opts.Unlocked {
		if comparison, err = all.compare(); err != nil {
			return nil, err
		}
		if diagnostics, err = all.compareDiagnostics(); err != nil {
			return nil, err
		}
	}
	md := renderReport(opts, root, revision, versions, rates, capacities, allTrials, allRows, comparison, diagnostics, winInfo, all.renderFailures())
	if err := os.WriteFile(reportPath, []byte(md), 0o644); err != nil {
		return nil, err
	}
	return &Summary{
		Dir:        opts.WorkDir,
		Rows:       allRows,
		Trials:     allTrials,
		Comparison: comparison,
		Report:     reportPath,
		RowsPath:   rowsPath,
		Invalid:    invalid,
	}, nil
}

const handOverWait = 2 * time.Minute

func handOver(ctx context.Context, path string, limit time.Duration) error {
	if path == "" {
		return nil
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		return err
	}
	for end := time.Now().Add(limit); ; {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("nobody removed %s within %s", path, limit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

const (
	maxOtherCores  = 1.0
	maxBlockReruns = 5
)

func (r *runner) runScenario(ctx context.Context, sc string, c Contestant, opts Options, mask string, rate float64, block, pos int) Row {
	var row Row
	winStart := time.Now()
	before := sampleOtherCPU()
	r.genCPUList, r.upCPUList = "", ""
	key, _ := upstreamFor(r.cpus, sc)
	r.scenario, r.up = sc, r.upstreams[key]
	restore, err := widenPorts(sc)
	if err != nil {
		row = r.initRow(sc, block, pos, c, opts.Budget, mask)
		invalidate(&row, err.Error())
		return row
	}
	defer restore()
	switch sc {
	case "S1":
		row = r.runS1(ctx, c, opts.Budget, mask, rate, opts.FixedRunDuration, block, pos)
		row.Rate = rate
	case "S1max":
		row = r.runS1(ctx, c, opts.Budget, mask, 0, opts.FixedRunDuration, block, pos)
	case "S1wrk":
		row = r.runS1wrk(ctx, c, opts.Budget, mask, opts.FixedRunDuration, block, pos)
	case "S2":
		row = r.runS2(ctx, c, opts.Budget, mask, rate, opts.FixedRunDuration, block, pos)
		row.Rate = rate
	case "S2max":
		row = r.runTunnels(ctx, sc, c, opts.Budget, mask, 0, opts.FixedRunDuration, block, pos)
	case "S1light", "S1mid", "S1high":
		row = r.runRequests(ctx, sc, c, opts.Budget, mask, rate, opts.FixedRunDuration, block, pos)
		row.Rate = rate
	case "S2light", "S2mid", "S2high":
		row = r.runTunnels(ctx, sc, c, opts.Budget, mask, rate, opts.FixedRunDuration, block, pos)
		row.Rate = rate
	case "S4":
		row = r.runS4(ctx, c, opts.Budget, mask, block, pos)
	case "S1bulk":
		row = r.runRequests(ctx, sc, c, opts.Budget, mask, rate, opts.FixedRunDuration, block, pos)
		row.Rate = rate
	case "S3down", "S3up", "S3both", "S4down", "S4up", "S4both":
		row = r.runData(ctx, sc, c, opts, mask, block, pos)
	case "S3":
		row = r.runS3(ctx, c, opts, mask, block, pos)
	case "S5":
		row = r.runS5(ctx, c, opts.Budget, mask, block, pos, sampleOtherCPU)
	case "S5burst":
		row = r.runS5burst(ctx, c, opts.Budget, mask, block, pos)
	case "S6":
		row = r.runS6(ctx, c, opts, mask, rate, block, pos)
		row.Rate = rate
	case "S7":
		row = r.runS7(ctx, c, opts, mask, rate, block, pos)
		row.Rate = rate
	case "S8":
		row = r.runS8(ctx, c, opts.Budget, mask, block, pos)
	default:
		row = r.initRow(sc, block, pos, c, opts.Budget, mask)
		invalidate(&row, "unknown scenario")
	}
	row.GenCPUList, row.UpstreamCPUList = r.genCPUList, r.upCPUList
	after := sampleOtherCPU()
	row.disturbance(before, after)
	if opts.Unlocked {
		row.markUnlocked()
	}
	r.applyWindows(ctx, &row, winStart, time.Now())
	return row
}

func (row *Row) disturbance(before, after otherCPUSample) {
	row.OtherCPUCores = otherCores(before, after)
	row.OtherCPUSeconds = max(0, float64(after.ticks-before.ticks)/userHZ)
	row.CacheDrops = after.drops - before.drops
	row.ReclaimedPages = after.freed - before.freed
	row.TCPPressures = after.tcp.pressures - before.tcp.pressures
	row.TCPTimeouts = after.tcp.timeouts - before.tcp.timeouts
	row.ListenOverflows = after.tcp.overflows - before.tcp.overflows
}

func (row *Row) disturbed() bool {
	return row.OtherCPUCores > maxOtherCores || row.CacheDrops > 0 || row.ReclaimedPages > maxReclaimedPages || row.TCPPressures > 0
}

func (r *runner) applyWindows(ctx context.Context, row *Row, t0, t1 time.Time) {
	if r.win == nil {
		return
	}
	m := r.win.sample(ctx, t0, t1)
	row.WindowsWatched = true
	row.WindowsOtherCores = m.otherCores
	row.WindowsMinFreeBytes = m.minFree
	row.WindowsSamplerCPU = m.samplerCPU
	row.OtherCPUCores += m.otherCores
}

func rowSummary(row Row) string {
	parts := []string{}
	for _, m := range claimMetrics(row.Scenario, row.Budget) {
		if v, ok := row.Metrics[m]; ok {
			parts = append(parts, fmt.Sprintf("%s=%.3g", m, v))
		}
	}
	parts = append(parts, fmt.Sprintf("up=%d/gen=%d", row.UpstreamCount, row.GeneratorCount))
	return strings.Join(parts, " ")
}

func SortRows(rows []Row) []Row {
	out := append([]Row(nil), rows...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Scenario != out[j].Scenario {
			return out[i].Scenario < out[j].Scenario
		}
		if out[i].Block != out[j].Block {
			return out[i].Block < out[j].Block
		}
		return out[i].Order < out[j].Order
	})
	return out
}
