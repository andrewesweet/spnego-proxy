package bench

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/changing"
	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

func (r *runner) initRow(scenario string, block, order int, c Contestant, budget int, mask string) Row {
	return Row{
		Scenario:      scenario,
		Block:         block,
		Order:         order,
		Contestant:    c.Name,
		Mask:          mask,
		Budget:        budget,
		Version:       scenarioVersions[scenario],
		Valid:         true,
		Metrics:       map[string]float64{},
		GitRevision:   r.revision,
		ToolVersions:  copyMap(r.versions),
		TimestampUnix: time.Now().Unix(),
	}
}

func invalidate(row *Row, reason string) {
	if reason == "" {
		return
	}
	row.Valid = false
	if row.InvalidReason == "" {
		row.InvalidReason = reason
	} else {
		row.InvalidReason += "; " + reason
	}
}

func (r *runner) fillMeasurement(row *Row, m *measurement) {
	if m == nil {
		invalidate(row, "no measurement")
		return
	}
	row.ClockGaps, row.ClockWatched = m.gaps, m.clocked
	proxyCPU := (m.after.CPU - m.before.CPU).Seconds()
	if proxyCPU < 0 {
		proxyCPU = 0
	}
	upCPU := m.upAfter.CPUSeconds - m.upBefore.CPUSeconds
	if upCPU < 0 {
		upCPU = 0
	}
	elapsed := m.wall
	if elapsed <= 0 {
		elapsed = m.elapsed.Seconds()
	}
	if elapsed <= 0 {
		elapsed = 1e-9
	}
	viol := m.upAfter.Violations - m.upBefore.Violations
	if viol < 0 {
		viol = 0
	}
	row.ProxyCPU = proxyCPU
	row.UpstreamCPU = upCPU
	row.LabCPU = m.labCPU
	row.SystemCPU = m.systemCPU
	row.UnassignedCPU = m.unassignedCPU
	row.CounterReadMs = float64(m.counterRead) / float64(time.Millisecond)
	row.WallSeconds = elapsed
	row.Violations = viol
	row.ProxyThreads = m.after.Threads
	row.UpstreamThreads = m.upAfter.Threads
	row.ProxyPeakBytes = m.after.CgroupPeak
	row.ProxyPSSBytes = m.after.PSS
	row.ProxyCPUShare = proxyCPU / elapsed / float64(row.Budget)
	genCPUs, upCPUs := m.cpusAllowed()
	row.UpstreamShare = upCPU / elapsed / float64(upCPUs)
	row.UpstreamPeakShare = m.upPeak / float64(upCPUs)
	if m.gen != nil {
		gen := m.gen
		row.Errors = errsJSON(gen.Errors)
		row.GeneratorCPU = m.genCPU
		row.GenThreads = gen.Threads
		row.GenCPUShare = m.genCPU / elapsed / float64(genCPUs)
		row.GenPeakShare = m.genPeak / float64(genCPUs)
	}
	markHelperLimited(row)
}

func checkFields(row *Row, cfg load.Config, m *measurement, answered int64) {
	if got := m.upAfter.Fields - m.upBefore.Fields; cfg.Changing != nil && got < answered {
		invalidate(row, fmt.Sprintf("%d of %d requests reached the upstream with the right %s", got, answered, changing.Name))
	}
}

func (m *measurement) cpusAllowed() (gen, up int) {
	gen, up = 4, m.upAfter.CPUsAllowed
	if m.gen != nil && m.gen.CPUsAllowed > 0 {
		gen = m.gen.CPUsAllowed
	}
	if up <= 0 {
		up = 4
	}
	return gen, up
}

const helperFlagLimit = 0.85

func markHelperLimited(row *Row) {
	row.HelperLimited = row.GenCPUShare > helperFlagLimit || row.UpstreamShare > helperFlagLimit
}

func (r *runner) checkToken(row *Row, tokens []string) {
	if len(tokens) == 0 {
		invalidate(row, "no token reached the upstream")
		return
	}
	if _, err := env.VerifyToken(r.kdc, tokens[len(tokens)-1]); err != nil {
		invalidate(row, "token rejected: "+err.Error())
	}
}

func (r *runner) checkTokenOf(c Contestant, row *Row, tokens []string) {
	if !c.direct() {
		r.checkToken(row, slices.DeleteFunc(slices.Clone(tokens), load.OwnToken))
	}
}

func dropIfHelperLimited(row *Row, metric string) {
	if row.GenCPUShare >= helperLimit || row.UpstreamShare >= helperLimit {
		delete(row.Metrics, metric)
		row.Metrics["helper_limited"] = 1
	}
}

const helperLimit = 0.70

func validateGenerator(row *Row, gen *load.Result) {
	if gen == nil {
		invalidate(row, "missing generator result")
		return
	}
	if gen.Errors.Total() != row.Excused {
		invalidate(row, fmt.Sprintf("generator errors=%d", gen.Errors.Total()))
	}
	if gen.Missed != 0 {
		invalidate(row, fmt.Sprintf("missed arrivals=%d", gen.Missed))
	}
	if gen.Unfinished != 0 {
		invalidate(row, fmt.Sprintf("unfinished=%d", gen.Unfinished))
	}
	if gen.WarmupErrors != 0 {
		invalidate(row, fmt.Sprintf("warm-up errors=%d", gen.WarmupErrors))
	}
}

func (r *runner) runS1(ctx context.Context, c Contestant, budget int, mask string, rate float64, duration time.Duration, block, order int) Row {
	name := "S1"
	if rate == 0 {
		name = "S1max"
	}
	return r.runRequests(ctx, name, c, budget, mask, rate, duration, block, order)
}

func (r *runner) runRequests(ctx context.Context, name string, c Contestant, budget int, mask string, rate float64, duration time.Duration, block, order int) Row {
	row := r.initRow(name, block, order, c, budget, mask)
	cfg := load.Config{
		Mode:           load.ModeS1,
		Rate:           rate,
		Duration:       duration,
		Conns:          64,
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
	r.opts.Workload.apply(&cfg)
	if isLoadLevel(name) {
		cfg.QueueCap = queueFor(rate, cfg.Conns)
	}
	if name == "S1bulk" {
		cfg.Mode, cfg.Tunnels, cfg.Beside = load.ModeS1bulk, bulkBeside, r.up.addr
	}
	m, err := r.measure(ctx, c, budget, mask, measureOpts{cfg: cfg, warmup: 20, clock: isLoadLevel(name) && name != "S1bulk"})
	if m == nil || m.gen == nil {
		if err != nil {
			invalidate(&row, "measure: "+err.Error())
		} else {
			invalidate(&row, "measure: no result")
		}
		return row
	}
	row = func() Row { rr := row; r.fillMeasurement(&rr, m); return rr }()
	if err != nil {
		invalidate(&row, "loadgen: "+err.Error())
	}
	gen := m.gen
	validateGenerator(&row, gen)
	row.Scheduled = gen.Scheduled
	row.Missed = gen.Missed
	row.Unfinished = gen.Unfinished
	row.StallsOver100ms = gen.StallsOver100ms
	upReq := m.upAfter.Requests - m.upBefore.Requests
	upConn := m.upAfter.Connects - m.upBefore.Connects
	row.UpstreamCount = upReq
	row.GeneratorCount = gen.Success
	if upReq != gen.Success {
		invalidate(&row, fmt.Sprintf("upstream requests %d != generator success %d", upReq, gen.Success))
	}
	if upConn != 0 {
		invalidate(&row, fmt.Sprintf("unexpected upstream CONNECTs %d", upConn))
	}
	if gen.Success != gen.Scheduled {
		invalidate(&row, fmt.Sprintf("success %d != scheduled %d", gen.Success, gen.Scheduled))
	}
	if row.Violations != 0 {
		invalidate(&row, fmt.Sprintf("upstream violations %d", row.Violations))
	}
	if gen.Success > 0 {
		row.Metrics["cpu_per_1k"] = row.ProxyCPU / float64(gen.Success) * 1000
		row.Metrics["lab_cpu_per_1k"] = row.LabCPU / float64(gen.Success) * 1000
	}
	if rate > 0 {
		row.Metrics["p50_ms"] = gen.Latency.P50Ms
		row.Metrics["p99_ms"] = gen.Latency.P99Ms
	}
	row.Metrics["throughput_rps"] = gen.ThroughputRPS
	if gen.ThroughputRPS <= 0 && gen.DurationSeconds > 0 {
		row.Metrics["throughput_rps"] = float64(gen.Success) / gen.DurationSeconds
	}
	checkFields(&row, cfg, m, gen.Success)
	if rate == 0 && !c.direct() {
		dropIfHelperLimited(&row, "throughput_rps")
	}
	if isLoadLevel(name) {
		row.fillLatency(gen)
	}
	if name == "S1bulk" {
		row.Metrics["lab_p50_ms"], row.Metrics["lab_p99_ms"], row.Metrics["lab_p999_ms"] = gen.Beside.P50Ms, gen.Beside.P99Ms, gen.Beside.P999Ms
		row.Metrics["bulk_gib_per_s"] = gen.BytesPerSecond / (1 << 30)
		if gen.BulkTunnels != bulkBeside || gen.BulkErrors.Total() != 0 {
			invalidate(&row, fmt.Sprintf("bulk tunnels %d != %d, errors=%d", gen.BulkTunnels, bulkBeside, gen.BulkErrors.Total()))
		}
	}
	r.checkTokenOf(c, &row, m.upAfter.Tokens)
	return row
}

func (r *runner) runS2(ctx context.Context, c Contestant, budget int, mask string, rate float64, duration time.Duration, block, order int) Row {
	return r.runTunnels(ctx, "S2", c, budget, mask, rate, duration, block, order)
}

func (r *runner) runTunnels(ctx context.Context, name string, c Contestant, budget int, mask string, rate float64, duration time.Duration, block, order int) Row {
	row := r.initRow(name, block, order, c, budget, mask)
	cfg := load.Config{
		Mode:        load.ModeS2,
		ConnectHost: "echo:443",
		Rate:        rate,
		Duration:    duration,
		Workers:     64,
		BodySize:    64,
		Timeout:     5 * time.Second,
		Drain:       2 * time.Second,
		Lead:        20 * time.Millisecond,
		QueueCap:    64,
		Seed:        1,
		SetGC:       true,
		GCPercent:   -1,
	}
	r.opts.Workload.apply(&cfg)
	if needsManyPorts(name) {
		row.Sources, row.BindMs = r.sources, r.bindMs
		if r.sources > 1 {
			cfg.Sources = r.sources
		}
	}
	if isLoadLevel(name) {
		cfg.Workers = loadLevelTunnels
		cfg.QueueCap = queueFor(rate, cfg.Workers)
	}
	var resets []int64
	var watch *resetWatch
	watchErr := errors.New("only a run with -rtt records packets")
	if r.opts.RTT > 0 {
		var err error
		if watch, err = watchResets(r.up.addr); err != nil {
			invalidate(&row, err.Error())
			return row
		}
	}
	m, err := r.measure(ctx, c, budget, mask, measureOpts{cfg: cfg, warmup: 20, clock: isLoadLevel(name) && name != "S1bulk"})
	if watch != nil {
		resets, row.KernelResets, watchErr = watch.finish()
	}
	if m == nil || m.gen == nil {
		if err != nil {
			invalidate(&row, "measure: "+err.Error())
		} else {
			invalidate(&row, "measure: no result")
		}
		return row
	}
	rr := row
	r.fillMeasurement(&rr, m)
	row = rr
	if err != nil {
		invalidate(&row, "loadgen: "+err.Error())
	}
	gen := m.gen
	applyResets(&row, gen, resets, watchErr)
	validateGenerator(&row, gen)
	row.Scheduled = gen.Scheduled
	row.Missed = gen.Missed
	row.Unfinished = gen.Unfinished
	row.StallsOver100ms = gen.StallsOver100ms
	upReq := m.upAfter.Requests - m.upBefore.Requests
	upConn := m.upAfter.Connects - m.upBefore.Connects
	row.UpstreamCount = upReq
	row.GeneratorCount = gen.Success
	if upReq < gen.Success || upReq > gen.Success+row.Excused {
		invalidate(&row, fmt.Sprintf("upstream requests %d != generator success %d", upReq, gen.Success))
	}
	if upConn != upReq {
		invalidate(&row, fmt.Sprintf("upstream CONNECTs %d != its requests %d", upConn, upReq))
	}
	if gen.Success+row.Excused != gen.Scheduled {
		invalidate(&row, fmt.Sprintf("success %d != scheduled %d", gen.Success, gen.Scheduled))
	}
	if row.Violations != 0 {
		invalidate(&row, fmt.Sprintf("upstream violations %d", row.Violations))
	}
	if gen.Success > 0 {
		row.Metrics["cpu_ms_per_tunnel"] = row.ProxyCPU / float64(gen.Success) * 1000
		row.Metrics["lab_cpu_ms_per_tunnel"] = row.LabCPU / float64(gen.Success) * 1000
	}
	if rate > 0 {
		row.Metrics["p50_ms"] = gen.Latency.P50Ms
		row.Metrics["p99_ms"] = gen.Latency.P99Ms
		row.Metrics["throughput_rps"] = gen.ThroughputRPS
	} else {
		row.Metrics["tunnels_per_s"] = gen.ThroughputRPS
		if row.ProxyCPUShare < proxyIsLimit && !c.direct() {
			dropIfHelperLimited(&row, "tunnels_per_s")
		}
	}
	if isLoadLevel(name) {
		row.fillLatency(gen)
	}
	r.checkTokenOf(c, &row, m.upAfter.Tokens)
	return row
}

func (r *runner) runS4(ctx context.Context, c Contestant, budget int, mask string, block, order int) Row {
	row := r.initRow("S4", block, order, c, budget, mask)
	cfg := load.Config{
		Mode:        load.ModeS4,
		ConnectHost: "bulk:443",
		Tunnels:     16,
		Bytes:       r.opts.S4Bytes,
		Chunk:       64 * 1024,
		Timeout:     10 * time.Second,
		Drain:       2 * time.Second,
		Lead:        20 * time.Millisecond,
		Seed:        1,
		SetGC:       true,
		GCPercent:   -1,
	}
	r.opts.Workload.apply(&cfg)
	m, err := r.measure(ctx, c, budget, mask, measureOpts{cfg: cfg, warmup: 20, peaks: true})
	if m == nil || m.gen == nil {
		if err != nil {
			invalidate(&row, "measure: "+err.Error())
		} else {
			invalidate(&row, "measure: no result")
		}
		return row
	}
	rr := row
	r.fillMeasurement(&rr, m)
	row = rr
	if err != nil {
		invalidate(&row, "loadgen: "+err.Error())
	}
	gen := m.gen
	validateGenerator(&row, gen)
	row.Scheduled = int64(cfg.Tunnels)
	row.Missed = gen.Missed
	row.Unfinished = gen.Unfinished
	row.StallsOver100ms = gen.StallsOver100ms
	upReq := m.upAfter.Requests - m.upBefore.Requests
	upConn := m.upAfter.Connects - m.upBefore.Connects
	upIn := m.upAfter.BytesIn - m.upBefore.BytesIn
	upOut := m.upAfter.BytesOut - m.upBefore.BytesOut
	row.UpstreamCount = upReq
	row.GeneratorCount = gen.Success
	if gen.TunnelsOpened != int64(cfg.Tunnels) {
		invalidate(&row, fmt.Sprintf("tunnels opened %d != %d", gen.TunnelsOpened, cfg.Tunnels))
	}
	if gen.Success != int64(cfg.Tunnels) {
		invalidate(&row, fmt.Sprintf("completed tunnels %d != %d", gen.Success, cfg.Tunnels))
	}
	if gen.BytesSent != cfg.Bytes || gen.BytesReceived != cfg.Bytes {
		invalidate(&row, fmt.Sprintf("bytes sent/recv %d/%d != target %d", gen.BytesSent, gen.BytesReceived, cfg.Bytes))
	}
	if upReq != int64(cfg.Tunnels) {
		invalidate(&row, fmt.Sprintf("upstream requests %d != tunnels %d", upReq, cfg.Tunnels))
	}
	if upConn != int64(cfg.Tunnels) {
		invalidate(&row, fmt.Sprintf("upstream CONNECTs %d != tunnels %d", upConn, cfg.Tunnels))
	}
	if upIn != gen.BytesSent || upOut != gen.BytesReceived {
		invalidate(&row, fmt.Sprintf("upstream bytes in/out %d/%d != generator %d/%d", upIn, upOut, gen.BytesSent, gen.BytesReceived))
	}
	if row.Violations != 0 {
		invalidate(&row, fmt.Sprintf("upstream violations %d", row.Violations))
	}
	if gen.BytesReceived > 0 {
		gib := float64(gen.BytesSent+gen.BytesReceived) / float64(1<<30)
		row.Metrics["cpu_sec_per_gib"] = row.ProxyCPU / gib
		row.Metrics["lab_cpu_sec_per_gib"] = row.LabCPU / gib
		if row.WallSeconds > 0 {
			row.Metrics[transferSeconds] = row.WallSeconds
			row.Metrics["gib_per_s"] = gib / row.WallSeconds
			dropIfHelperLimited(&row, "gib_per_s")
		}
	}
	r.checkToken(&row, m.upAfter.Tokens)
	return row
}

func (r *runner) runS5(ctx context.Context, c Contestant, budget int, mask string, block, order int, sample func() otherCPUSample) Row {
	row := r.initRow("S5", block, order, c, budget, mask)
	tcpBefore := sample()
	_, lim := limitsFor(budget, mask)
	pctx := ctx
	if len(c.Env) > 0 {
		pctx = env.WithEnv(ctx, c.Env)
	}
	proxy, err := env.StartProxy(pctx, c.Bin, r.kdc, r.up.addr, lim, "-max-conns", "0")
	if err != nil {
		invalidate(&row, "start proxy: "+err.Error())
		return row
	}
	defer r.end(proxy)
	if err := warmupProxy(ctx, proxy.Addr, 20); err != nil {
		invalidate(&row, "warm-up: "+err.Error())
		return row
	}
	beforeSnap, err := r.snapshotCounters(ctx, proxy)
	if err != nil {
		invalidate(&row, "baseline counters: "+err.Error())
		return row
	}
	baseline := beforeSnap.proxy
	upBefore := beforeSnap.upstream

	stages := append([]int(nil), r.opts.S5Stages...)
	maxStage := 0
	for _, n := range stages {
		if n > maxStage {
			maxStage = n
		}
	}
	var (
		idleUsage     env.Usage
		activeUsage   env.Usage
		haveReadings  bool
		totalOpened   int64
		totalProbed   int64
		totalMissed   int64
		totalUnfin    int64
		totalErrors   ErrorsJSON
		genCPUSum     float64
		genWallSum    float64
		genCPUs       int
		genThreadsMax int
		maxLatencyP50 float64
		maxLatencyP99 float64
		errDetails    []string
	)
	start := time.Now()
	for _, n := range stages {
		if n <= 0 {
			continue
		}
		cfg := load.Config{
			Mode:        load.ModeS5,
			Target:      proxy.Addr,
			ConnectHost: "echo:443",
			IdleTunnels: n,
			Hold:        r.opts.S5Hold,
			ProbeSize:   16 << 10,
			Timeout:     5 * time.Second,
			Drain:       1 * time.Second,
			Seed:        1,
			SetGC:       true,
			GCPercent:   -1,
		}
		var stageIdle, stageActive env.Usage
		var idleOK, activeOK bool
		var readErr string
		gen, gerr := r.runLoadgen(ctx, cfg, func(ev load.Event) {
			switch ev.Phase {
			case "idle":
				if idleOK {
					return
				}
				if u, uerr := proxy.Usage(); uerr == nil {
					stageIdle = u
					idleOK = true
				} else {
					readErr = "idle usage: " + uerr.Error()
				}
			case "active":
				if activeOK {
					return
				}
				if u, uerr := proxy.Usage(); uerr == nil {
					stageActive = u
					activeOK = true
				} else {
					readErr = "active usage: " + uerr.Error()
				}
			}
		})
		if gen == nil {
			errDetails = append(errDetails, fmt.Sprintf("stage %d: %v", n, gerr))
			continue
		}
		if gerr != nil {
			errDetails = append(errDetails, fmt.Sprintf("stage %d loadgen: %v", n, gerr))
		}
		if !idleOK || !activeOK {
			reason := readErr
			if reason == "" {
				reason = "missing memory reading"
			}
			if !idleOK {
				reason = "missing idle reading"
			}
			if !activeOK {
				reason = "missing active reading"
			}
			errDetails = append(errDetails, fmt.Sprintf("stage %d: %s", n, reason))
		}
		totalOpened += gen.TunnelsOpened
		totalProbed += gen.TunnelsProbed
		totalMissed += gen.Missed
		totalUnfin += gen.Unfinished
		totalErrors = addErrors(totalErrors, errsJSON(gen.Errors))
		genCPUSum += gen.ProcessCPUSeconds
		genWallSum += gen.WallSeconds
		if gen.CPUsAllowed > 0 {
			genCPUs = gen.CPUsAllowed
		}
		if gen.Threads > genThreadsMax {
			genThreadsMax = gen.Threads
		}
		if gen.TunnelsOpened != int64(n) || gen.TunnelsProbed != int64(n) || gen.TunnelsProbeFailed != 0 || gen.Errors.Total() != 0 || gen.Unfinished != 0 {
			errDetails = append(errDetails, fmt.Sprintf("stage %d: opened=%d probed=%d failed=%d errors=%d unfinished=%d",
				n, gen.TunnelsOpened, gen.TunnelsProbed, gen.TunnelsProbeFailed, gen.Errors.Total(), gen.Unfinished))
		}
		if n == maxStage {
			if idleOK && activeOK {
				idleUsage = stageIdle
				activeUsage = stageActive
				haveReadings = true
			}
			maxLatencyP50 = gen.Latency.P50Ms
			maxLatencyP99 = gen.Latency.P99Ms
		}
	}
	elapsed := time.Since(start).Seconds()
	afterSnap, uerr := r.snapshotCounters(ctx, proxy)
	if uerr != nil {
		invalidate(&row, "usage: "+uerr.Error())
		return row
	}
	after, upAfter := afterSnap.proxy, afterSnap.upstream
	tcpAfter := sample()
	overflows := tcpAfter.tcp.overflows - tcpBefore.tcp.overflows
	if overflows < 0 {
		overflows = 0
	}
	timeouts := tcpAfter.tcp.timeouts - tcpBefore.tcp.timeouts
	if timeouts < 0 {
		timeouts = 0
	}
	row.ListenOverflows = overflows
	row.TCPTimeouts = timeouts
	if overflows > 0 {
		invalidate(&row, fmt.Sprintf("listen overflows=%d", overflows))
	}
	if timeouts > 0 {
		invalidate(&row, fmt.Sprintf("TCP timeouts=%d", timeouts))
	}
	if len(errDetails) > 0 {
		invalidate(&row, joinStrings(errDetails, "; "))
	}
	proxyCPU := (after.CPU - baseline.CPU).Seconds()
	if proxyCPU < 0 {
		proxyCPU = 0
	}
	upCPU := upAfter.CPUSeconds - upBefore.CPUSeconds
	if upCPU < 0 {
		upCPU = 0
	}
	viol := upAfter.Violations - upBefore.Violations
	if viol < 0 {
		viol = 0
	}
	row.Errors = totalErrors
	row.Scheduled = totalOpened
	row.Missed = totalMissed
	row.Unfinished = totalUnfin
	row.ProxyCPU = proxyCPU
	row.UpstreamCPU = upCPU
	row.WallSeconds = elapsed
	row.GeneratorCPU = genCPUSum
	systemCPU := systemCPUSeconds(beforeSnap.guest, afterSnap.guest)
	row.SystemCPU = systemCPU
	row.UnassignedCPU = max(0, systemCPU-proxyCPU-genCPUSum-upCPU)
	row.CounterReadMs = float64(max(beforeSnap.took, afterSnap.took)) / float64(time.Millisecond)
	row.ProxyCPUShare = proxyCPU / elapsed / float64(budget)
	upCPUs := upAfter.CPUsAllowed
	if upCPUs <= 0 {
		upCPUs = 4
	}
	row.UpstreamShare = upCPU / elapsed / float64(upCPUs)
	if genCPUs <= 0 {
		genCPUs = 4
	}
	if elapsed > 0 {
		row.GenCPUShare = genCPUSum / elapsed / float64(genCPUs)
	}
	markHelperLimited(&row)
	row.GenThreads = genThreadsMax
	row.UpstreamThreads = upAfter.Threads
	row.ProxyPeakBytes = after.CgroupPeak
	row.Violations = viol
	upReq := upAfter.Requests - upBefore.Requests
	upConn := upAfter.Connects - upBefore.Connects
	upIn := upAfter.BytesIn - upBefore.BytesIn
	upOut := upAfter.BytesOut - upBefore.BytesOut
	row.UpstreamCount = upReq
	row.GeneratorCount = totalOpened
	if totalErrors.Total != 0 {
		invalidate(&row, fmt.Sprintf("generator errors=%d", totalErrors.Total))
	}
	if totalMissed != 0 {
		invalidate(&row, fmt.Sprintf("missed=%d", totalMissed))
	}
	if totalUnfin != 0 {
		invalidate(&row, fmt.Sprintf("unfinished=%d", totalUnfin))
	}
	if totalOpened != totalProbed {
		invalidate(&row, fmt.Sprintf("opened %d != probed %d", totalOpened, totalProbed))
	}
	if upReq != totalOpened {
		invalidate(&row, fmt.Sprintf("upstream requests %d != opened %d", upReq, totalOpened))
	}
	if upConn != totalOpened {
		invalidate(&row, fmt.Sprintf("upstream CONNECTs %d != opened %d", upConn, totalOpened))
	}
	wantProbeBytes := totalProbed * int64(16<<10)
	if upIn != wantProbeBytes || upOut != wantProbeBytes {
		invalidate(&row, fmt.Sprintf("upstream probe bytes in/out %d/%d != %d", upIn, upOut, wantProbeBytes))
	}
	if row.Violations != 0 {
		invalidate(&row, fmt.Sprintf("upstream violations %d", row.Violations))
	}
	if haveReadings {
		row.ProxyPSSBytes = idleUsage.PSS
		row.ProxyThreads = idleUsage.Threads
	} else if maxStage > 0 {
		invalidate(&row, "missing idle or active reading")
	}
	if maxStage > 0 && haveReadings {
		row.Metrics["baseline_pss_mib"] = float64(baseline.PSS) / (1 << 20)
		row.Metrics["idle_pss_mib"] = float64(idleUsage.PSS) / (1 << 20)
		row.Metrics["idle_cgroup_mib"] = float64(idleUsage.CgroupBytes) / (1 << 20)
		row.Metrics["idle_rss_mib"] = float64(idleUsage.RSS) / (1 << 20)
		row.Metrics["active_pss_mib"] = float64(activeUsage.PSS) / (1 << 20)
		row.Metrics["active_cgroup_mib"] = float64(activeUsage.CgroupBytes) / (1 << 20)
		row.Metrics["active_rss_mib"] = float64(activeUsage.RSS) / (1 << 20)
		row.Metrics["after_pss_mib"] = float64(after.PSS) / (1 << 20)
		row.Metrics["pss_bytes_per_tunnel"] = float64(idleUsage.PSS-baseline.PSS) / float64(maxStage)
		row.Metrics["cgroup_bytes_per_tunnel"] = float64(idleUsage.CgroupBytes-baseline.CgroupBytes) / float64(maxStage)
		row.Metrics["threads"] = float64(idleUsage.Threads)
		row.Metrics["echo_p50_ms"] = maxLatencyP50
		row.Metrics["echo_p99_ms"] = maxLatencyP99
	} else if maxStage > 0 {
		row.Metrics["after_pss_mib"] = float64(after.PSS) / (1 << 20)
	}
	return row
}

func (r *runner) runS5burst(ctx context.Context, c Contestant, budget int, mask string, block, order int) Row {
	row := r.initRow("S5burst", block, order, c, budget, mask)
	tcpBefore := sampleOtherCPU()
	_, lim := limitsFor(budget, mask)
	pctx := ctx
	if len(c.Env) > 0 {
		pctx = env.WithEnv(ctx, c.Env)
	}
	proxy, err := env.StartProxy(pctx, c.Bin, r.kdc, r.up.addr, lim, "-max-conns", "0")
	if err != nil {
		invalidate(&row, "start proxy: "+err.Error())
		return row
	}
	defer r.end(proxy)
	beforeSnap, err := r.snapshotCounters(ctx, proxy)
	if err != nil {
		invalidate(&row, "baseline counters: "+err.Error())
		return row
	}
	baseline, upBefore := beforeSnap.proxy, beforeSnap.upstream
	cfg := load.Config{
		Mode:        load.ModeS5burst,
		Target:      proxy.Addr,
		ConnectHost: "echo:443",
		IdleTunnels: 500,
		Timeout:     5 * time.Second,
		Drain:       1 * time.Second,
		Seed:        1,
		SetGC:       true,
		GCPercent:   -1,
	}
	start := time.Now()
	gen, gerr := r.runLoadgen(ctx, cfg, nil)
	elapsed := time.Since(start).Seconds()
	if gen == nil {
		if gerr != nil {
			invalidate(&row, "loadgen: "+gerr.Error())
		} else {
			invalidate(&row, "loadgen: no result")
		}
		return row
	}
	if gerr != nil {
		invalidate(&row, "loadgen: "+gerr.Error())
	}
	afterSnap, uerr := r.snapshotCounters(ctx, proxy)
	if uerr != nil {
		invalidate(&row, "usage: "+uerr.Error())
		return row
	}
	after, upAfter := afterSnap.proxy, afterSnap.upstream
	tcpAfter := sampleOtherCPU()
	overflows := tcpAfter.tcp.overflows - tcpBefore.tcp.overflows
	if overflows < 0 {
		overflows = 0
	}
	timeouts := tcpAfter.tcp.timeouts - tcpBefore.tcp.timeouts
	if timeouts < 0 {
		timeouts = 0
	}
	row.ListenOverflows = overflows
	row.TCPTimeouts = timeouts
	validateGenerator(&row, gen)
	if gen.TunnelsOpened != 500 {
		invalidate(&row, fmt.Sprintf("tunnels opened %d != 500", gen.TunnelsOpened))
	}
	upReq := upAfter.Requests - upBefore.Requests
	upConn := upAfter.Connects - upBefore.Connects
	viol := upAfter.Violations - upBefore.Violations
	if viol < 0 {
		viol = 0
	}
	row.Scheduled = 500
	row.Missed = gen.Missed
	row.Unfinished = gen.Unfinished
	row.Errors = errsJSON(gen.Errors)
	row.UpstreamCount = upReq
	row.GeneratorCount = gen.TunnelsOpened
	if upReq != gen.TunnelsOpened {
		invalidate(&row, fmt.Sprintf("upstream requests %d != opened %d", upReq, gen.TunnelsOpened))
	}
	if upConn != gen.TunnelsOpened {
		invalidate(&row, fmt.Sprintf("upstream CONNECTs %d != opened %d", upConn, gen.TunnelsOpened))
	}
	if viol != 0 {
		row.Violations = viol
		invalidate(&row, fmt.Sprintf("upstream violations %d", viol))
	}
	proxyCPU := (after.CPU - baseline.CPU).Seconds()
	if proxyCPU < 0 {
		proxyCPU = 0
	}
	upCPU := upAfter.CPUSeconds - upBefore.CPUSeconds
	if upCPU < 0 {
		upCPU = 0
	}
	row.ProxyCPU = proxyCPU
	row.UpstreamCPU = upCPU
	row.GeneratorCPU = gen.ProcessCPUSeconds
	row.WallSeconds = elapsed
	systemCPU := systemCPUSeconds(beforeSnap.guest, afterSnap.guest)
	row.SystemCPU = systemCPU
	row.UnassignedCPU = max(0, systemCPU-proxyCPU-gen.ProcessCPUSeconds-upCPU)
	row.CounterReadMs = float64(max(beforeSnap.took, afterSnap.took)) / float64(time.Millisecond)
	if elapsed > 0 {
		row.ProxyCPUShare = proxyCPU / elapsed / float64(budget)
		upCPUs := upAfter.CPUsAllowed
		if upCPUs <= 0 {
			upCPUs = 4
		}
		row.UpstreamShare = upCPU / elapsed / float64(upCPUs)
		genCPUs := gen.CPUsAllowed
		if genCPUs <= 0 {
			genCPUs = 4
		}
		row.GenCPUShare = gen.ProcessCPUSeconds / elapsed / float64(genCPUs)
	}
	markHelperLimited(&row)
	row.ProxyThreads = after.Threads
	row.GenThreads = gen.Threads
	row.UpstreamThreads = upAfter.Threads
	row.ProxyPSSBytes = after.PSS
	row.ProxyPeakBytes = after.CgroupPeak
	row.Metrics["last_open_ms"] = gen.LastOpenMs
	row.Metrics["open_p99_ms"] = gen.OpenLatency.P99Ms
	row.Metrics["open_p50_ms"] = gen.OpenLatency.P50Ms
	row.Metrics["listen_overflows"] = float64(overflows)
	return row
}

const startupSamples = 5

func (r *runner) runS8(ctx context.Context, c Contestant, budget int, mask string, block, order int) Row {
	row := r.initRow("S8", block, order, c, budget, mask)
	guestStart := time.Now()
	guestBefore := sampleOtherCPU()
	guestBeforeTook := time.Since(guestStart)
	upBefore, err := r.up.snapshot(ctx)
	if err != nil {
		invalidate(&row, "upstream snapshot: "+err.Error())
		return row
	}
	_, lim := limitsFor(budget, mask)
	pctx := ctx
	if len(c.Env) > 0 {
		pctx = env.WithEnv(ctx, c.Env)
	}
	start := time.Now()
	starts := make([]float64, 0, startupSamples)
	for range startupSamples {
		took, err := env.TimeStartup(pctx, c.Bin, r.kdc, r.up.addr, lim)
		if err != nil {
			invalidate(&row, "startup: "+err.Error())
			return row
		}
		starts = append(starts, took.Seconds()*1000)
	}
	p1, err := env.StartProxy(pctx, c.Bin, r.kdc, r.up.addr, lim)
	if err != nil {
		invalidate(&row, "start proxy: "+err.Error())
		return row
	}
	status, gerr := singleGET(ctx, p1.Addr, "http://any/bytes/64?seed=s8start")
	if gerr != nil || status != 200 {
		invalidate(&row, fmt.Sprintf("first 200: status=%d err=%v", status, gerr))
	}
	p1Usage, _ := p1.Usage()
	tSig := time.Now()
	sigErr := p1.Signal(syscall.SIGTERM)
	if sigErr != nil {
		invalidate(&row, "SIGTERM idle: "+sigErr.Error())
	}
	code1, werr1 := p1.Wait(10 * time.Second)
	idleMs := time.Since(tSig).Seconds() * 1000
	if code1 != 0 || (werr1 != nil && code1 < 0) {
		invalidate(&row, fmt.Sprintf("idle exit code=%d err=%v", code1, werr1))
	}
	_ = p1.Stop()

	p2, err := env.StartProxy(pctx, c.Bin, r.kdc, r.up.addr, lim)
	if err != nil {
		invalidate(&row, "start loaded proxy: "+err.Error())
		return row
	}
	conns, kerr := keepAliveGETs(ctx, p2.Addr, 16)
	if kerr != nil {
		invalidate(&row, "loaded setup: "+kerr.Error())
	}
	p2Usage, _ := p2.Usage()
	tSig = time.Now()
	sigErr = p2.Signal(syscall.SIGTERM)
	if sigErr != nil {
		invalidate(&row, "SIGTERM loaded: "+sigErr.Error())
	}
	code2, werr2 := p2.Wait(10 * time.Second)
	loadedMs := time.Since(tSig).Seconds() * 1000
	totalElapsed := time.Since(start).Seconds()
	if code2 != 0 || (werr2 != nil && code2 < 0) {
		invalidate(&row, fmt.Sprintf("loaded exit code=%d err=%v", code2, werr2))
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	_ = p2.Stop()
	upAfter, err := r.up.snapshot(ctx)
	if err != nil {
		invalidate(&row, "upstream snapshot after: "+err.Error())
		return row
	}
	upReq := upAfter.Requests - upBefore.Requests
	viol := upAfter.Violations - upBefore.Violations
	if viol < 0 {
		viol = 0
	}
	row.Errors = errorsFromCounts(0, 0, 0, 0, 0, 0)
	if gerr != nil || status != 200 {
		row.Errors.Status++
	}
	if kerr != nil {
		row.Errors.Connect++
	}
	row.Errors.Total = row.Errors.Connect + row.Errors.Status + row.Errors.Timeout + row.Errors.Reset + row.Errors.ShortBody + row.Errors.BadHash
	const requests = startupSamples + 1 + 16
	row.Scheduled = requests
	row.UpstreamCount = upReq
	row.GeneratorCount = requests
	if upReq != requests {
		invalidate(&row, fmt.Sprintf("upstream requests %d != generator count %d", upReq, requests))
	}
	if viol != 0 {
		row.Violations = viol
		invalidate(&row, fmt.Sprintf("upstream violations %d", viol))
	}
	row.UpstreamCPU = upAfter.CPUSeconds - upBefore.CPUSeconds
	row.WallSeconds = totalElapsed
	row.ProxyCPU = p2Usage.CPU.Seconds()
	guestEnd := time.Now()
	guestAfter := sampleOtherCPU()
	guestAfterTook := time.Since(guestEnd)
	row.SystemCPU = systemCPUSeconds(guestBefore, guestAfter)
	row.UnassignedCPU = max(0, row.SystemCPU-row.ProxyCPU-row.UpstreamCPU)
	row.CounterReadMs = float64(max(guestBeforeTook, guestAfterTook)) / float64(time.Millisecond)
	row.ProxyThreads = p2Usage.Threads
	row.ProxyPeakBytes = p2Usage.CgroupPeak
	row.ProxyPSSBytes = p2Usage.PSS
	row.UpstreamThreads = upAfter.Threads
	if p1Usage.Threads > row.ProxyThreads {
		row.ProxyThreads = p1Usage.Threads
	}
	if totalElapsed > 0 {
		row.ProxyCPUShare = row.ProxyCPU / totalElapsed / float64(budget)
	}
	upCPUs := upAfter.CPUsAllowed
	if upCPUs <= 0 {
		upCPUs = 4
	}
	if totalElapsed > 0 && row.UpstreamCPU > 0 {
		row.UpstreamShare = row.UpstreamCPU / totalElapsed / float64(upCPUs)
	}
	markHelperLimited(&row)
	row.Metrics["startup_ms"] = medianOf(starts)
	row.Metrics["shutdown_idle_ms"] = idleMs
	row.Metrics["shutdown_loaded_ms"] = loadedMs
	return row
}

func addErrors(a, b ErrorsJSON) ErrorsJSON {
	return ErrorsJSON{
		Connect: a.Connect + b.Connect, Status: a.Status + b.Status, Timeout: a.Timeout + b.Timeout,
		Reset: a.Reset + b.Reset, ShortBody: a.ShortBody + b.ShortBody, BadHash: a.BadHash + b.BadHash,
		Total: a.Total + b.Total,
	}
}

func joinStrings(s []string, sep string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += sep
		}
		out += v
	}
	return out
}
