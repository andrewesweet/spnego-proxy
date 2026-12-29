package bench

import (
	"context"
	"fmt"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

func (r *runner) runS3(ctx context.Context, c Contestant, opts Options, mask string, block, order int) Row {
	row := r.initRow("S3", block, order, c, opts.Budget, mask)
	dirs := []struct {
		name   string
		upload bool
	}{
		{"download", false},
		{"upload", true},
	}
	var (
		totalProxyCPU, totalUpCPU, totalLabCPU, totalGenCPU, totalWall float64
		totalSystemCPU, totalUnassignedCPU                             float64
		maxCounterReadMs                                               float64
		totalScheduled, totalSuccess, totalMissed                      int64
		totalUnfinished, totalUpCount, totalViol                       int64
		totalErrors                                                    ErrorsJSON
		peakBytes, pssBytes                                            int64
		maxThreads, maxGenThreads, maxUpThreads                        int
		maxGenShare, maxUpShare                                        float64
	)
	for _, d := range dirs {
		cfg := load.Config{
			Mode:           load.ModeS3,
			Upload:         d.upload,
			Duration:       opts.FixedRunDuration,
			Conns:          16,
			BodySize:       1 << 20,
			Timeout:        10 * time.Second,
			Drain:          2 * time.Second,
			Lead:           20 * time.Millisecond,
			QueueCap:       64,
			WarmupRequests: 1,
			Seed:           1,
			SetGC:          true,
			GCPercent:      -1,
		}
		r.opts.Workload.apply(&cfg)
		m, err := r.measure(ctx, c, opts.Budget, mask, measureOpts{cfg: cfg, warmup: 20, peaks: true})
		if m == nil || m.gen == nil {
			if err != nil {
				invalidate(&row, d.name+": measure: "+err.Error())
			} else {
				invalidate(&row, d.name+": measure: no result")
			}
			return row
		}
		if err != nil {
			invalidate(&row, d.name+" loadgen: "+err.Error())
		}
		gen := m.gen
		validateGenerator(&row, gen)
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
		upReq := m.upAfter.Requests - m.upBefore.Requests
		upConn := m.upAfter.Connects - m.upBefore.Connects
		upIn := m.upAfter.BytesIn - m.upBefore.BytesIn
		upOut := m.upAfter.BytesOut - m.upBefore.BytesOut
		viol := m.upAfter.Violations - m.upBefore.Violations
		if viol < 0 {
			viol = 0
		}
		if gen.Success == 0 {
			invalidate(&row, d.name+": no completed bodies")
		}
		if gen.Success != gen.Scheduled {
			invalidate(&row, fmt.Sprintf("%s: success %d != scheduled %d", d.name, gen.Success, gen.Scheduled))
		}
		rowBodyBytes := gen.Success * int64(cfg.BodySize)
		if d.upload {
			if gen.BytesSent != rowBodyBytes {
				invalidate(&row, fmt.Sprintf("%s: body bytes sent %d != %d", d.name, gen.BytesSent, rowBodyBytes))
			}
			if upIn != rowBodyBytes {
				invalidate(&row, fmt.Sprintf("%s: upstream bytes in %d != %d", d.name, upIn, rowBodyBytes))
			}
		} else {
			if gen.BytesReceived != rowBodyBytes {
				invalidate(&row, fmt.Sprintf("%s: body bytes received %d != %d", d.name, gen.BytesReceived, rowBodyBytes))
			}
			if upOut != rowBodyBytes {
				invalidate(&row, fmt.Sprintf("%s: upstream bytes out %d != %d", d.name, upOut, rowBodyBytes))
			}
		}
		if upReq != gen.Success {
			invalidate(&row, fmt.Sprintf("%s: upstream requests %d != success %d", d.name, upReq, gen.Success))
		}
		if upConn != 0 {
			invalidate(&row, fmt.Sprintf("%s: unexpected upstream CONNECTs %d", d.name, upConn))
		}
		if viol != 0 {
			invalidate(&row, fmt.Sprintf("%s: upstream violations %d", d.name, viol))
		}
		genCPUs := gen.CPUsAllowed
		if genCPUs <= 0 {
			genCPUs = 4
		}
		genShare := m.genCPU / elapsed / float64(genCPUs)
		if genShare > maxGenShare {
			maxGenShare = genShare
		}
		upCPUs := m.upAfter.CPUsAllowed
		if upCPUs <= 0 {
			upCPUs = 4
		}
		upShare := upCPU / elapsed / float64(upCPUs)
		if upShare > maxUpShare {
			maxUpShare = upShare
		}
		row.GenPeakShare = max(row.GenPeakShare, m.genPeak/float64(genCPUs))
		row.UpstreamPeakShare = max(row.UpstreamPeakShare, m.upPeak/float64(upCPUs))
		gib := float64(rowBodyBytes) / float64(1<<30)
		if gib > 0 {
			cpuPerGiB := proxyCPU / gib
			labPerGiB := m.labCPU / gib
			gibPerS := gib / elapsed
			if gen.DurationSeconds > 0 {
				gibPerS = gib / gen.DurationSeconds
			}
			row.Metrics[d.name+"_cpu_sec_per_gib"] = cpuPerGiB
			row.Metrics[d.name+"_lab_cpu_sec_per_gib"] = labPerGiB
			row.Metrics[d.name+"_gib_per_s"] = gibPerS
			if genShare >= helperLimit || upShare >= helperLimit {
				delete(row.Metrics, d.name+"_gib_per_s")
				row.Metrics[d.name+"_helper_limited"] = 1
			}
		}
		totalProxyCPU += proxyCPU
		totalUpCPU += upCPU
		totalLabCPU += m.labCPU
		totalGenCPU += m.genCPU
		totalSystemCPU += m.systemCPU
		totalUnassignedCPU += m.unassignedCPU
		counterMs := float64(m.counterRead) / float64(time.Millisecond)
		if counterMs > maxCounterReadMs {
			maxCounterReadMs = counterMs
		}
		totalWall += elapsed
		totalScheduled += gen.Scheduled
		totalSuccess += gen.Success
		totalMissed += gen.Missed
		totalUnfinished += gen.Unfinished
		totalUpCount += upReq
		totalViol += viol
		totalErrors = addErrors(totalErrors, errsJSON(gen.Errors))
		if m.after.CgroupPeak > peakBytes {
			peakBytes = m.after.CgroupPeak
		}
		if m.after.PSS > pssBytes {
			pssBytes = m.after.PSS
		}
		if m.after.Threads > maxThreads {
			maxThreads = m.after.Threads
		}
		if gen.Threads > maxGenThreads {
			maxGenThreads = gen.Threads
		}
		if m.upAfter.Threads > maxUpThreads {
			maxUpThreads = m.upAfter.Threads
		}
		r.checkToken(&row, m.upAfter.Tokens)
	}
	row.Errors = totalErrors
	row.Scheduled = totalScheduled
	row.GeneratorCount = totalSuccess
	row.UpstreamCount = totalUpCount
	row.Missed = totalMissed
	row.Unfinished = totalUnfinished
	row.Violations = totalViol
	row.ProxyCPU = totalProxyCPU
	row.UpstreamCPU = totalUpCPU
	row.LabCPU = totalLabCPU
	row.SystemCPU = totalSystemCPU
	row.UnassignedCPU = totalUnassignedCPU
	row.CounterReadMs = maxCounterReadMs
	row.GeneratorCPU = totalGenCPU
	row.WallSeconds = totalWall
	row.ProxyPeakBytes = peakBytes
	row.ProxyPSSBytes = pssBytes
	row.ProxyThreads = maxThreads
	row.GenThreads = maxGenThreads
	row.UpstreamThreads = maxUpThreads
	row.GenCPUShare = maxGenShare
	row.UpstreamShare = maxUpShare
	if totalWall > 0 {
		row.ProxyCPUShare = totalProxyCPU / totalWall / float64(opts.Budget)
	}
	markHelperLimited(&row)
	return row
}

func (r *runner) runS6(ctx context.Context, c Contestant, opts Options, mask string, rate float64, block, order int) Row {
	row := r.initRow("S6", block, order, c, opts.Budget, mask)
	cfg := load.Config{
		Mode:           load.ModeS6,
		Rate:           rate,
		Duration:       opts.FixedRunDuration,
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
		SlowReaders:    64,
		SlowRate:       32 * 1024,
		SlowBody:       64 << 20,
	}
	r.opts.Workload.apply(&cfg)
	m, err := r.measure(ctx, c, opts.Budget, mask, measureOpts{cfg: cfg, warmup: 20})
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
	row.Scheduled = gen.Scheduled
	row.Missed = gen.Missed
	row.Unfinished = gen.Unfinished
	upReq := m.upAfter.Requests - m.upBefore.Requests
	row.UpstreamCount = upReq
	row.GeneratorCount = gen.Success
	if upReq != gen.Success {
		invalidate(&row, fmt.Sprintf("upstream requests %d != generator success %d", upReq, gen.Success))
	}
	if gen.Success != gen.Scheduled {
		invalidate(&row, fmt.Sprintf("success %d != scheduled %d", gen.Success, gen.Scheduled))
	}
	if row.Violations != 0 {
		invalidate(&row, fmt.Sprintf("upstream violations %d", row.Violations))
	}
	blocked := m.upAfter.BlockedWrites - m.upBefore.BlockedWrites
	validateS6Slow(&row, gen, cfg.SlowReaders, blocked)
	checkFields(&row, cfg, m, gen.Success)
	row.Metrics["p99_ms"] = gen.Latency.P99Ms
	row.Metrics["proxy_peak_mib"] = float64(row.ProxyPeakBytes) / float64(1<<20)
	r.checkToken(&row, m.upAfter.Tokens)
	return row
}

func validateS6Slow(row *Row, gen *load.Result, slowReaders int, blockedWrites int64) {
	if gen.SlowRequests != int64(slowReaders) {
		invalidate(row, fmt.Sprintf("slow requests %d != %d", gen.SlowRequests, slowReaders))
	}
	if gen.SlowErrors.Total() != 0 {
		invalidate(row, fmt.Sprintf("slow reader errors=%d", gen.SlowErrors.Total()))
	}
	if gen.SlowFinished != 0 {
		invalidate(row, fmt.Sprintf("slow reader finished early=%d", gen.SlowFinished))
	}
	if blockedWrites <= 0 {
		invalidate(row, "slow readers were not held back: no blocked upstream write")
	}
}

func (r *runner) runS7(ctx context.Context, c Contestant, opts Options, mask string, capacity float64, block, order int) Row {
	row := r.initRow("S7", block, order, c, opts.Budget, mask)
	final := 12 * time.Second
	if opts.Quick {
		final = 3 * time.Second
	}
	cfg := load.Config{
		Mode:           load.ModeS7,
		Rate:           capacity,
		StepDuration:   opts.FixedRunDuration,
		FinalDuration:  final,
		Conns:          512,
		BodySize:       1024,
		Timeout:        5 * time.Second,
		Drain:          2 * time.Second,
		Lead:           20 * time.Millisecond,
		QueueCap:       64,
		WarmupRequests: 0,
		Seed:           1,
		SetGC:          true,
		GCPercent:      -1,
	}
	r.opts.Workload.apply(&cfg)
	m, err := r.measure(ctx, c, opts.Budget, mask, measureOpts{
		cfg: cfg, warmup: 20, steps: cfg.S7Steps(),
		// The probe needs a place beside the 512 connections, which fill the default limit.
		extraArgs: []string{"-max-conns", "1024"},
	})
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
	if gen.WarmupErrors != 0 {
		invalidate(&row, fmt.Sprintf("warm-up errors=%d", gen.WarmupErrors))
	}
	row.Scheduled = gen.Scheduled
	row.Missed = gen.Missed
	row.Unfinished = gen.Unfinished
	upReq := m.upAfter.Requests - m.upBefore.Requests
	row.UpstreamCount = upReq
	row.GeneratorCount = gen.Success
	validateS7(&row, gen, upReq)
	checkFields(&row, cfg, m, gen.Success+gen.ProbeSuccess)
	if row.GenCPUShare >= helperLimit {
		invalidate(&row, fmt.Sprintf("generator busy %.0f%% >= %.0f%%", row.GenCPUShare*100, helperLimit*100))
	}
	if row.UpstreamShare >= helperLimit {
		invalidate(&row, fmt.Sprintf("upstream busy %.0f%% >= %.0f%%", row.UpstreamShare*100, helperLimit*100))
	}
	// A proxy that never recovers scores the whole final phase; it is not excused.
	row.Metrics["recovery_ms"] = gen.RecoveryMs
	row.Metrics["never_recovered"] = 0
	if !gen.Recovered {
		row.Metrics["never_recovered"] = 1
	}
	row.Steps = make([]StepRow, 0, len(gen.Steps))
	genCPUs, upCPUs := m.cpusAllowed()
	for i, st := range gen.Steps {
		step := StepRow{
			Name:            st.Name,
			Multiplier:      st.Multiplier,
			Rate:            st.Rate,
			DurationSeconds: st.DurationSeconds,
			Scheduled:       st.Scheduled,
			Started:         st.Started,
			Sent:            st.Sent,
			Success:         st.Success,
			Missed:          st.Missed,
			NotOffered:      st.NotOffered,
			Refused:         st.Refused,
			Failed:          st.Failed,
			GoodputRPS:      st.GoodputRPS,
			P99Ms:           st.Latency.P99Ms,
			P50Ms:           st.Latency.P50Ms,
			AtEnd:           st.AtEnd,
			Errors:          errsJSON(st.Errors),
		}
		var cpu stepCPU
		if i < len(m.steps) {
			cpu = m.steps[i]
		}
		step.judge(cpu, genCPUs, upCPUs, opts.Budget)
		row.Steps = append(row.Steps, step)
		if step.NotMeasured != "" {
			continue
		}
		if st.Multiplier == 2.0 {
			row.Metrics["goodput_2x"] = st.GoodputRPS
			row.Metrics["p99_2x_ms"] = st.Latency.P99Ms
		}
		if st.Multiplier == 0.5 && st.Name == "0.5x" {
			row.Metrics["goodput_0.5x_rps"] = st.GoodputRPS
		}
	}
	if share, ok := overloadShare(row.Steps); ok {
		row.Metrics["goodput_2x_share"] = share
	}
	r.checkToken(&row, m.upAfter.Tokens)
	return row
}

// validateS7 makes body integrity and the upstream count fatal, while proxy
// overload errors stay as data.
func validateS7(row *Row, gen *load.Result, upReq int64) {
	if row.Violations != 0 {
		invalidate(row, fmt.Sprintf("upstream violations %d", row.Violations))
	}
	if gen.Errors.BadHash != 0 {
		invalidate(row, fmt.Sprintf("body hash mismatch=%d", gen.Errors.BadHash))
	}
	// A request that got no answer may or may not have reached the upstream, so
	// the count has bounds: every good answer came from there, no refusal did.
	least := gen.Success + gen.ProbeSuccess
	most := (gen.Sent - gen.Errors.Status) + (gen.ProbeSent - gen.ProbeStatus)
	if upReq < least || upReq > most {
		invalidate(row, fmt.Sprintf("upstream requests %d outside %d..%d (good answers..sent and not refused)", upReq, least, most))
	}
}

// overloadShare is the throughput at twice the capacity over that of the best
// step. Capacity has a latency limit and so is no measure of the most a proxy
// can serve: dividing by it would reward a proxy that is slow below saturation.
// There is no share if a step was not measured. It could have been the best.
func overloadShare(steps []StepRow) (share float64, ok bool) {
	best, twice := 0.0, 0.0
	for _, st := range steps {
		if st.NotMeasured != "" {
			return 0, false
		}
		best = max(best, st.GoodputRPS)
		if st.Multiplier == 2.0 {
			twice = st.GoodputRPS
		}
	}
	if best == 0 {
		return 0, true
	}
	return twice / best, true
}
