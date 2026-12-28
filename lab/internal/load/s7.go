package load

import (
	"context"
	"crypto/sha256"
	"math"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

var (
	s7Multipliers = []float64{0.5, 1.0, 1.5, 2.0, 0.5}
	s7Names       = []string{"0.5x", "1x", "1.5x", "2x", "0.5x-return"}
)

const (
	s7OfferWait      = 50 * time.Millisecond
	s7ProbeInterval  = 20 * time.Millisecond
	s7ProbeRun       = 10
	s7MaxConnections = 512
)

type s7WorkerStat struct {
	phase []workerStat
}

type s7Probe struct {
	target time.Time
	lat    time.Duration
	ok     bool
	sent   bool
	status bool
}

// S7Steps are the lengths of the steps. The first one starts Lead after measure_start.
func (c *Config) S7Steps() []time.Duration {
	return []time.Duration{c.StepDuration, c.StepDuration, c.StepDuration, c.StepDuration, c.FinalDuration}
}

func runS7(ctx context.Context, cfg *Config, res *Result) error {
	if cfg.dial == nil {
		cfg.dial = dialTCP
	}
	if cfg.waitSlot == nil {
		cfg.waitSlot = waitUntil
	}
	maxConns := cfg.Conns
	if maxConns <= 0 || maxConns > s7MaxConnections {
		maxConns = s7MaxConnections
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	phaseDur := cfg.S7Steps()
	if cfg.Progress != nil {
		cfg.Progress(Event{Type: "event", Phase: "measure_start", UnixNano: time.Now().UnixNano()})
	}
	base := time.Now().Add(cfg.Lead)
	totalDur := 4*cfg.StepDuration + cfg.FinalDuration

	// The probe client keeps its own connection and offers 50 requests per second
	// before, during and after the overload.
	var probeWG sync.WaitGroup
	var probes []s7Probe
	probeWG.Add(1)
	go func() {
		defer probeWG.Done()
		probes = runS7Probes(runCtx, cfg, base, totalDur)
	}()

	free := make(chan int, maxConns)
	chans := make([]chan slot, maxConns)
	stats := make([]s7WorkerStat, maxConns)
	for i := range maxConns {
		free <- i
		chans[i] = make(chan slot, 1)
		stats[i].phase = make([]workerStat, len(phaseDur))
		for p := range stats[i].phase {
			stats[i].phase[p].Worker = i
		}
	}
	notOffered := make([]atomic.Int64, len(phaseDur))
	cs := newConnSet()
	var wg sync.WaitGroup
	for i := range maxConns {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			s7Worker(runCtx, cfg, cs, id, chans[id], free, &stats[id])
		}(i)
	}

	scheduled, missed, winScheduled, schedCPU := scheduleS7(runCtx, cfg, phaseDur, base, chans, free, notOffered)

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(cfg.Drain):
		cancel()
		cs.closeAll()
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
		}
	}
	probeWG.Wait()

	phaseStarted := make([]int64, len(phaseDur))
	phaseSent := make([]int64, len(phaseDur))
	phaseCompleted := make([]int64, len(phaseDur))
	phaseSuccess := make([]int64, len(phaseDur))
	phaseErrors := make([]Errors, len(phaseDur))
	phaseHists := make([]Histogram, len(phaseDur))
	for i := range stats {
		ws := &stats[i]
		for p := range ws.phase {
			st := &ws.phase[p]
			phaseStarted[p] += st.Started
			phaseSent[p] += st.Sent
			phaseCompleted[p] += st.Completed
			phaseSuccess[p] += st.Success
			phaseErrors[p].merge(st.Errors)
			phaseHists[p].Merge(&st.Hist)
			res.StallsOver100ms += st.Stalls
		}
	}
	for _, p := range probes {
		if p.sent {
			res.ProbeSent++
		}
		if p.ok {
			res.ProbeSuccess++
		}
		if p.status {
			res.ProbeStatus++
		}
	}
	res.SchedulerCPUSeconds = schedCPU
	res.Scheduled = 0
	res.Started = 0
	res.Sent = 0
	res.Success = 0
	res.Missed = 0
	res.NotOffered = 0
	res.Refused = 0
	res.Failed = 0
	res.Unfinished = 0
	res.Steps = make([]StepResult, len(phaseDur))
	finalStart := base.Add(4 * cfg.StepDuration)
	baselineEnd := base.Add(cfg.StepDuration)
	totalDur = 4*cfg.StepDuration + cfg.FinalDuration
	res.DurationSeconds = totalDur.Seconds()
	for p := range phaseDur {
		no := notOffered[p].Load()
		queuedUnstarted := scheduled[p] - no - phaseStarted[p]
		if queuedUnstarted > 0 {
			missed[p] += queuedUnstarted
		}
		if missed[p] < 0 {
			missed[p] = 0
		}
		res.Scheduled += scheduled[p]
		res.Started += phaseStarted[p]
		res.Sent += phaseSent[p]
		res.Success += phaseSuccess[p]
		res.Missed += missed[p]
		res.NotOffered += no
		res.Errors.merge(phaseErrors[p])
		refused := phaseErrors[p].Connect + phaseErrors[p].Status
		failed := phaseErrors[p].Total() - refused
		res.Refused += refused
		res.Failed += failed
		if phaseStarted[p] > phaseCompleted[p] {
			res.Unfinished += phaseStarted[p] - phaseCompleted[p]
		}
		summary := phaseHists[p].Summary()
		goodput := 0.0
		if phaseDur[p] > 0 {
			goodput = float64(phaseSuccess[p]) / phaseDur[p].Seconds()
		}
		res.Steps[p] = StepResult{
			Name:            s7Names[p],
			Multiplier:      s7Multipliers[p],
			Rate:            cfg.Rate * s7Multipliers[p],
			DurationSeconds: phaseDur[p].Seconds(),
			Scheduled:       scheduled[p],
			Started:         phaseStarted[p],
			Sent:            phaseSent[p],
			Success:         phaseSuccess[p],
			Missed:          missed[p],
			NotOffered:      no,
			Refused:         refused,
			Failed:          failed,
			GoodputRPS:      goodput,
			Errors:          phaseErrors[p],
			Latency:         summary,
		}
	}
	_ = winScheduled
	if res.DurationSeconds > 0 {
		res.ThroughputRPS = float64(res.Success) / res.DurationSeconds
	}
	res.Recovered, res.RecoveryMs = s7Recovery(probes, base, baselineEnd, finalStart, cfg.FinalDuration)
	return nil
}

func runS7Probes(ctx context.Context, cfg *Config, base time.Time, total time.Duration) []s7Probe {
	interval := s7ProbeInterval
	end := base.Add(total)
	var out []s7Probe
	var conn net.Conn
	var cr *connReader
	h := sha256.New()
	sumBuf := make([]byte, 0, 32)
	wbuf := make([]byte, 0, 512)
	closeConn := func() {
		if conn != nil {
			_ = conn.Close()
			conn = nil
		}
	}
	defer closeConn()
	ensure := func() bool {
		if conn != nil {
			return true
		}
		c, err := cfg.dial(ctx, cfg.Target, cfg.Timeout)
		if err != nil {
			return false
		}
		conn = c
		if cr == nil {
			cr = newConnReader(conn, 64*1024)
		} else {
			cr.reset(conn)
		}
		return true
	}
	next := base
	seq := int64(0)
	for next.Before(end) {
		cfg.waitSlot(next)
		if ctx.Err() != nil {
			break
		}
		p := s7Probe{target: next}
		if !ensure() {
			closeConn()
		} else {
			setDeadline(conn, cfg.Timeout)
			req := buildS1Request(wbuf, cfg.Host, cfg.BodySize, seedFor(cfg.Seed, -1000000-seq), "")
			if err := writeAll(conn, req); err != nil {
				closeConn()
			} else {
				p.sent = true
				kind, sb, _ := readFullResponse(cr, h, sumBuf, true)
				sumBuf = sb
				if kind != "" {
					if kind == "status" {
						p.status = true
					}
					closeConn()
				} else {
					lat := time.Since(next)
					if lat < 0 {
						lat = 0
					}
					p.lat = lat
					p.ok = true
				}
			}
		}
		out = append(out, p)
		seq++
		now := time.Now()
		next = next.Add(interval)
		if next.Before(now) {
			skip := int64(now.Sub(next)/interval) + 1
			next = next.Add(time.Duration(skip) * interval)
		}
	}
	return out
}

func s7Recovery(probes []s7Probe, start, baselineEnd, overloadEnd time.Time, finalDur time.Duration) (bool, float64) {
	var baseline Histogram
	for _, p := range probes {
		if p.ok && !p.target.Before(start) && p.target.Before(baselineEnd) {
			baseline.Add(p.lat)
		}
	}
	if baseline.Count == 0 {
		return false, float64(finalDur) / float64(time.Millisecond)
	}
	threshold := 2 * baseline.Quantile(0.99)
	run := 0
	for _, p := range probes {
		if p.target.Before(overloadEnd) {
			continue
		}
		if p.ok && p.lat < threshold {
			run++
		} else {
			run = 0
		}
		if run == s7ProbeRun {
			d := p.target.Sub(overloadEnd)
			if d < 0 {
				d = 0
			}
			step := s7ProbeInterval
			d = ((d + step - 1) / step) * step
			return true, float64(d) / float64(time.Millisecond)
		}
	}
	return false, float64(finalDur) / float64(time.Millisecond)
}

func scheduleS7(ctx context.Context, cfg *Config, phaseDur []time.Duration, base time.Time, chans []chan slot, free chan int, notOffered []atomic.Int64) (scheduled, missed, winScheduled []int64, cpuSeconds float64) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cpu0, _ := threadCPUSeconds()
	scheduled = make([]int64, len(phaseDur))
	missed = make([]int64, len(phaseDur))
	winScheduled = make([]int64, 1)
	var seq int64
	phaseStart := base
	finalStart := base
	for _, d := range phaseDur[:len(phaseDur)-1] {
		finalStart = finalStart.Add(d)
	}
	var offers sync.WaitGroup
	dispatch := func(s slot) {
		select {
		case w := <-free:
			chans[w] <- s
			return
		default:
		}
		offers.Add(1)
		go func() {
			defer offers.Done()
			timer := time.NewTimer(s7OfferWait)
			defer timer.Stop()
			select {
			case w := <-free:
				select {
				case chans[w] <- s:
				case <-ctx.Done():
					notOffered[s.phase].Add(1)
				}
			case <-timer.C:
				notOffered[s.phase].Add(1)
			case <-ctx.Done():
				notOffered[s.phase].Add(1)
			}
		}()
	}
	for p, mult := range s7Multipliers {
		dur := phaseDur[p]
		rate := cfg.Rate * mult
		n := int64(math.Round(rate * dur.Seconds()))
		if n < 1 {
			n = 1
		}
		scheduled[p] = n
		stepNanos := float64(time.Second) / rate
		for i := int64(0); i < n; i++ {
			if ctx.Err() != nil {
				missed[p] += n - i
				break
			}
			target := phaseStart.Add(time.Duration(math.Round(float64(i) * stepNanos)))
			cfg.waitSlot(target)
			s := slot{at: target, seq: seq, phase: p, window: -1}
			seq++
			if p == len(s7Multipliers)-1 && !target.Before(finalStart) {
				winScheduled[0]++
			}
			dispatch(s)
		}
		phaseStart = phaseStart.Add(dur)
	}
	offers.Wait()
	for _, ch := range chans {
		close(ch)
	}
	cpu1, _ := threadCPUSeconds()
	return scheduled, missed, winScheduled, cpu1 - cpu0
}

func s7Worker(ctx context.Context, cfg *Config, cs *connSet, id int, ch <-chan slot, free chan<- int, ws *s7WorkerStat) {
	var conn net.Conn
	bufSize := cfg.BodySize + 8192
	if bufSize < 64*1024 {
		bufSize = 64 * 1024
	}
	var cr *connReader
	h := sha256.New()
	sumBuf := make([]byte, 0, 32)
	wbuf := make([]byte, 0, 512)
	closeConn := func() {
		if conn != nil {
			cs.remove(conn)
			_ = conn.Close()
			conn = nil
		}
	}
	defer closeConn()
	ensureConn := func() bool {
		if conn != nil {
			return true
		}
		c, err := cfg.dial(ctx, cfg.Target, cfg.Timeout)
		if err != nil {
			return false
		}
		conn = c
		cs.add(conn)
		if cr == nil {
			cr = newConnReader(conn, bufSize)
		} else {
			cr.reset(conn)
		}
		return true
	}

	for task := range ch {
		if ctx.Err() != nil {
			break
		}
		st := &ws.phase[task.phase]
		st.Started++
		if !ensureConn() {
			st.Errors.add("connect")
			st.Completed++
			free <- id
			continue
		}
		setDeadline(conn, cfg.Timeout)
		req := buildS1Request(wbuf, cfg.Host, cfg.BodySize, seedFor(cfg.Seed, task.seq), "")
		if err := writeAll(conn, req); err != nil {
			st.Errors.add(errorKind(err, "write"))
			closeConn()
			st.Completed++
			free <- id
			continue
		}
		st.Sent++
		kind, sb, _ := readFullResponse(cr, h, sumBuf, true)
		sumBuf = sb
		if kind != "" {
			st.Errors.add(kind)
			closeConn()
			st.Completed++
			free <- id
			continue
		}
		lat := time.Since(task.at)
		if lat < 0 {
			lat = 0
		}
		st.Success++
		st.Hist.Add(lat)
		if lat > 100*time.Millisecond {
			st.Stalls++
		}
		st.Completed++
		free <- id
	}
}
