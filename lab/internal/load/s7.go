package load

import (
	"context"
	"crypto/sha256"
	"hash"
	"math"
	"net"
	"runtime"
	"sync"
	"time"
)

var (
	s7Multipliers = []float64{0.5, 1.0, 1.5, 2.0, 0.5}
	s7Names       = []string{"0.5x", "1x", "1.5x", "2x", "0.5x-return"}
)

const (
	recoveryWindow = 500 * time.Millisecond
	// recoveryRun is how many good windows in a row make a recovery. One stall
	// later in the run is noise, not a relapse.
	recoveryRun = 3
)

type s7WorkerStat struct {
	phase        []workerStat
	warmupErrors int64
	win          []Histogram
}

func runS7(ctx context.Context, cfg *Config, res *Result) error {
	workers := cfg.Conns
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	phaseDur := []time.Duration{cfg.StepDuration, cfg.StepDuration, cfg.StepDuration, cfg.StepDuration, cfg.FinalDuration}
	numWindows := int(cfg.FinalDuration / recoveryWindow)
	if numWindows < 1 {
		numWindows = 1
	}
	stats := make([]s7WorkerStat, workers)
	chans := make([]chan slot, workers)
	var wg, ready sync.WaitGroup
	cs := newConnSet()
	for i := 0; i < workers; i++ {
		stats[i].phase = make([]workerStat, len(phaseDur))
		stats[i].win = make([]Histogram, numWindows)
		for p := range stats[i].phase {
			stats[i].phase[p].Worker = i
		}
		chans[i] = make(chan slot, cfg.QueueCap)
		wg.Add(1)
		ready.Add(1)
		go func(id int) {
			defer wg.Done()
			var once sync.Once
			readyDone := func() { once.Do(ready.Done) }
			s7Worker(runCtx, cfg, cs, id, chans[id], &stats[id], readyDone)
		}(i)
	}
	ready.Wait()
	if cfg.Progress != nil {
		cfg.Progress(Event{Type: "event", Phase: "measure_start", UnixNano: time.Now().UnixNano()})
	}
	base := time.Now().Add(cfg.Lead)
	scheduled, missed, winScheduled, schedCPU := scheduleS7(runCtx, cfg, phaseDur, numWindows, base, chans)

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

	phaseStarted := make([]int64, len(phaseDur))
	phaseCompleted := make([]int64, len(phaseDur))
	phaseSuccess := make([]int64, len(phaseDur))
	phaseErrors := make([]Errors, len(phaseDur))
	phaseHists := make([]Histogram, len(phaseDur))
	winHists := make([]Histogram, numWindows)
	var warmupErrors int64
	for i := range stats {
		ws := &stats[i]
		warmupErrors += ws.warmupErrors
		for p := range ws.phase {
			st := &ws.phase[p]
			phaseStarted[p] += st.Started
			phaseCompleted[p] += st.Completed
			phaseSuccess[p] += st.Success
			phaseErrors[p].merge(st.Errors)
			phaseHists[p].Merge(&st.Hist)
			res.StallsOver100ms += st.Stalls
		}
		for w := range ws.win {
			winHists[w].Merge(&ws.win[w])
		}
	}

	res.WarmupErrors = warmupErrors
	res.SchedulerCPUSeconds = schedCPU
	res.Scheduled = 0
	res.Started = 0
	res.Success = 0
	res.Missed = 0
	res.Unfinished = 0
	res.Steps = make([]StepResult, len(phaseDur))
	totalDur := 4*cfg.StepDuration + cfg.FinalDuration
	for p := range phaseDur {
		queuedUnstarted := scheduled[p] - missed[p] - phaseStarted[p]
		if queuedUnstarted > 0 {
			missed[p] += queuedUnstarted
		}
		if missed[p] < 0 {
			missed[p] = 0
		}
		res.Scheduled += scheduled[p]
		res.Started += phaseStarted[p]
		res.Success += phaseSuccess[p]
		res.Missed += missed[p]
		res.Errors.merge(phaseErrors[p])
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
			Success:         phaseSuccess[p],
			Missed:          missed[p],
			GoodputRPS:      goodput,
			Errors:          phaseErrors[p],
			Latency:         summary,
		}
	}
	res.DurationSeconds = totalDur.Seconds()
	if res.DurationSeconds > 0 {
		res.ThroughputRPS = float64(res.Success) / res.DurationSeconds
	}
	start := recoveryStart(winHists, winScheduled)
	if start >= 0 {
		res.Recovered = true
		// A window's p99 is only known when the 500 ms window completes.
		res.RecoveryMs = float64(start+1) * float64(recoveryWindow) / float64(time.Millisecond)
	} else {
		// No recovery is a result, the worst there is: at least the whole phase.
		res.RecoveryMs = float64(cfg.FinalDuration) / float64(time.Millisecond)
	}
	return nil
}

// recoveryStart returns the first window that opens a run of recoveryRun good
// ones, or -1. A window is good when at least 99 % of the requests due in it
// succeeded, with a p99 under 10 ms. Counting only the successes would call a
// proxy that refuses most requests quickly recovered.
func recoveryStart(windows []Histogram, scheduled []int64) int {
	run := 0
	for k := range windows {
		h := &windows[k]
		if h.Count > 0 && float64(h.Count) >= 0.99*float64(scheduled[k]) && h.Quantile(0.99) < 10*time.Millisecond {
			run++
		} else {
			run = 0
		}
		if run == recoveryRun {
			return k - recoveryRun + 1
		}
	}
	return -1
}

func scheduleS7(ctx context.Context, cfg *Config, phaseDur []time.Duration, numWindows int, base time.Time, chans []chan slot) (scheduled, missed, winScheduled []int64, cpuSeconds float64) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cpu0, _ := threadCPUSeconds()
	scheduled = make([]int64, len(phaseDur))
	missed = make([]int64, len(phaseDur))
	winScheduled = make([]int64, numWindows)
	workers := int64(len(chans))
	var seq int64
	phaseStart := base
	finalStart := base
	for _, d := range phaseDur[:len(phaseDur)-1] {
		finalStart = finalStart.Add(d)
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
			waitUntil(target)
			s := slot{at: target, seq: seq, phase: p, window: -1}
			seq++
			if p == len(s7Multipliers)-1 {
				wi := int(target.Sub(finalStart) / recoveryWindow)
				if wi < 0 {
					wi = 0
				}
				if wi >= numWindows {
					wi = numWindows - 1
				}
				s.window = wi
				winScheduled[wi]++
			}
			w := int(s.seq % workers)
			select {
			case chans[w] <- s:
			default:
				missed[p]++
			}
		}
		phaseStart = phaseStart.Add(dur)
	}
	for _, ch := range chans {
		close(ch)
	}
	cpu1, _ := threadCPUSeconds()
	return scheduled, missed, winScheduled, cpu1 - cpu0
}

func s7Worker(ctx context.Context, cfg *Config, cs *connSet, id int, ch <-chan slot, ws *s7WorkerStat, readyDone func()) {
	var conn net.Conn
	bufSize := cfg.BodySize + 8192
	if bufSize < 64*1024 {
		bufSize = 64 * 1024
	}
	var cr *connReader
	var h hash.Hash = sha256.New()
	sumBuf := make([]byte, 0, 32)
	wbuf := make([]byte, 0, 512)
	var token string
	firstOnConn := false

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
		c, err := dialTCP(ctx, cfg.Target, cfg.Timeout)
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
		firstOnConn = true
		if cfg.DirectToken {
			token = fakeToken()
		}
		return true
	}

	for w := 0; w < cfg.WarmupRequests; w++ {
		if !ensureConn() {
			ws.warmupErrors++
			break
		}
		setDeadline(conn, cfg.Timeout)
		useToken := ""
		if cfg.DirectToken && firstOnConn {
			useToken = token
		}
		req := buildS1Request(wbuf, cfg.Host, cfg.BodySize, seedFor(cfg.Seed, -1-int64(id*1000+w)), useToken)
		if err := writeAll(conn, req); err != nil {
			ws.warmupErrors++
			closeConn()
			continue
		}
		firstOnConn = false
		kind, sb, _ := readFullResponse(cr, h, sumBuf, true)
		sumBuf = sb
		if kind != "" {
			ws.warmupErrors++
			closeConn()
		}
	}
	readyDone()

	for task := range ch {
		if ctx.Err() != nil {
			break
		}
		st := &ws.phase[task.phase]
		st.Started++
		if task.at.IsZero() {
			task.at = time.Now()
		}
		if !ensureConn() {
			st.Errors.add("connect")
			st.Completed++
			continue
		}
		setDeadline(conn, cfg.Timeout)
		useToken := ""
		if cfg.DirectToken && firstOnConn {
			useToken = token
		}
		req := buildS1Request(wbuf, cfg.Host, cfg.BodySize, seedFor(cfg.Seed, task.seq), useToken)
		if err := writeAll(conn, req); err != nil {
			st.Errors.add(errorKind(err, "write"))
			closeConn()
			st.Completed++
			continue
		}
		firstOnConn = false
		kind, sb, _ := readFullResponse(cr, h, sumBuf, true)
		sumBuf = sb
		if kind != "" {
			st.Errors.add(kind)
			closeConn()
			st.Completed++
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
		if task.window >= 0 && task.window < len(ws.win) {
			ws.win[task.window].Add(lat)
		}
	}
}
