package load

import (
	"context"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

type slot struct {
	at     time.Time
	seq    int64
	phase  int
	window int
}

// WSL guest timer wakeups are about 0.5-1.5 ms late; spinning near each intended
// start keeps start jitter sub-microsecond.
const scheduleSpinWindow = 2 * time.Millisecond

func waitUntil(target time.Time) {
	for {
		d := time.Until(target)
		if d <= 0 {
			return
		}
		if d > scheduleSpinWindow {
			time.Sleep(d - scheduleSpinWindow)
			continue
		}
		for time.Now().Before(target) {
		}
		return
	}
}

func scheduleSlots(ctx context.Context, cfg *Config, base time.Time, chans []chan slot) (scheduled, missed int64, cpuSeconds float64) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cpu0, _ := threadCPUSeconds()

	scheduled = int64(math.Round(cfg.Rate * cfg.Duration.Seconds()))
	if scheduled < 1 {
		scheduled = 1
	}
	wait := cfg.waitSlot
	if wait == nil {
		wait = waitUntil
	}
	spinNanos := float64(time.Second) / cfg.Rate
	workers := int64(len(chans))
	for i := int64(0); i < scheduled; i++ {
		if ctx.Err() != nil {
			missed += scheduled - i
			break
		}
		offset := time.Duration(math.Round(float64(i) * spinNanos))
		target := base.Add(offset)
		wait(target)
		if cfg.MaxLateness > 0 && time.Since(target) > cfg.MaxLateness {
			missed++
			continue
		}
		w := int(i % workers)
		select {
		case chans[w] <- slot{at: target, seq: i}:
		default:
			missed++
		}
	}
	for _, ch := range chans {
		close(ch)
	}
	cpu1, _ := threadCPUSeconds()
	return scheduled, missed, cpu1 - cpu0
}

func saturate(ctx context.Context, end time.Time, chans []chan slot) int64 {
	var seq atomic.Int64
	var wg sync.WaitGroup
	for _, ch := range chans {
		wg.Go(func() {
			defer close(ch)
			for ctx.Err() == nil {
				if !time.Now().Before(end) {
					return
				}
				select {
				case ch <- slot{seq: seq.Add(1) - 1}:
				case <-ctx.Done():
					seq.Add(-1)
				}
			}
		})
	}
	wg.Wait()
	return seq.Load()
}

type workerStat struct {
	Worker        int
	Started       int64
	Completed     int64
	Sent          int64
	Success       int64
	Errors        Errors
	Lost          []LostTunnel
	WarmupErrors  int64
	Hist          Histogram
	Stalls        int64
	BytesSent     int64
	BytesReceived int64
}

func seedFor(base uint64, seq int64) uint64 {
	return base*0x9e3779b97f4a7c15 + uint64(seq) + 1
}

type scheduledWorkerFunc func(ctx context.Context, cfg *Config, cs *connSet, id int, ch <-chan slot, started, completed *atomic.Int64, st *workerStat, readyDone func())

func executeScheduled(ctx context.Context, cfg *Config, res *Result, workers int, fn scheduledWorkerFunc) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	chans := make([]chan slot, workers)
	stats := make([]workerStat, workers)
	stalls := newStallTracker()
	if cfg.Mode == ModeS1 || cfg.Mode == ModeS2 || cfg.Mode == ModeS1bulk {
		cfg.stalls = stalls
	}
	if cfg.Rate > 0 && (cfg.Mode == ModeS1 || cfg.Mode == ModeS2) {
		cfg.windows = newWindows(cfg.Duration)
	}
	cs := newConnSet()
	var started, completed atomic.Int64
	var wg, ready sync.WaitGroup
	for i := 0; i < workers; i++ {
		depth := cfg.QueueCap
		if cfg.Rate == 0 {
			depth = 0
		}
		chans[i] = make(chan slot, depth)
		wg.Add(1)
		ready.Add(1)
		go func(id int) {
			defer wg.Done()
			st := &stats[id]
			st.Worker = id
			var once sync.Once
			readyDone := func() { once.Do(ready.Done) }
			fn(runCtx, cfg, cs, id, chans[id], &started, &completed, st, readyDone)
		}(i)
	}
	ready.Wait()
	if cfg.preSchedule != nil {
		cfg.preSchedule()
	}
	if cfg.Progress != nil {
		cfg.Progress(Event{Type: "event", Phase: "measure_start", UnixNano: time.Now().UnixNano()})
	}
	base := time.Now().Add(cfg.Lead)
	res.LoadUnixNano = base.UnixNano()
	if stalls != nil {
		stalls.start(base)
	}
	if cfg.windows != nil {
		cfg.windows.base = base
	}
	var scheduled, missed int64
	var schedCPU float64
	if cfg.Rate > 0 {
		scheduled, missed, schedCPU = scheduleSlots(runCtx, cfg, base, chans)
	} else {
		waitUntil(base)
		scheduled = saturate(runCtx, base.Add(cfg.Duration), chans)
	}
	feedSeconds := time.Since(base).Seconds()
	if cfg.postSchedule != nil {
		cfg.postSchedule()
	}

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
	if cfg.Mode == ModeS1 || cfg.Mode == ModeS2 || cfg.Mode == ModeS1bulk {
		endTarget := base.Add(cfg.Duration)
		if cfg.Rate > 0 && scheduled > 0 {
			endTarget = base.Add(time.Duration(float64(scheduled-1) * float64(time.Second) / cfg.Rate))
		}
		stalls.finish(endTarget)
	}
	startedN := started.Load()
	completedN := completed.Load()
	queuedUnstarted := scheduled - missed - startedN
	if queuedUnstarted > 0 {
		missed += queuedUnstarted
	}
	if missed < 0 {
		missed = 0
	}
	res.Scheduled = scheduled
	res.Started = startedN
	res.Missed = missed
	res.Unfinished = startedN - completedN
	if res.Unfinished < 0 {
		res.Unfinished = 0
	}
	res.DurationSeconds = feedSeconds
	if cfg.Rate > 0 {
		res.DurationSeconds = float64(scheduled) / cfg.Rate
	}
	res.SchedulerCPUSeconds = schedCPU
	res.Workers = make([]WorkerCPU, 0, workers)
	var hist, apart Histogram
	var workerStalls int64
	for i := range stats {
		st := &stats[i]
		res.Success += st.Success
		res.Errors.merge(st.Errors)
		res.LostTunnels = append(res.LostTunnels, st.Lost...)
		res.WarmupErrors += st.WarmupErrors
		workerStalls += st.Stalls
		res.BytesSent += st.BytesSent
		res.BytesReceived += st.BytesReceived
		if cfg.apart > 0 && i >= cfg.apart {
			apart.Merge(&st.Hist)
		} else {
			hist.Merge(&st.Hist)
		}
		res.Workers = append(res.Workers, WorkerCPU{
			Worker:  st.Worker,
			Success: st.Success,
		})
	}
	if cfg.Mode == ModeS1 || cfg.Mode == ModeS2 || cfg.Mode == ModeS1bulk {
		res.StallsOver100ms = stalls.total()
	} else {
		res.StallsOver100ms = workerStalls
	}
	res.Windows = cfg.windows.summary()
	res.Latency, res.Buckets, res.Beside = hist.Summary(), hist.Buckets(), apart.Summary()
	if res.DurationSeconds > 0 {
		res.ThroughputRPS = float64(res.Success) / res.DurationSeconds
	}
	return nil
}
