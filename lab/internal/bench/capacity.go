package bench

import (
	"context"
	"fmt"
	"math"
	"time"
)

func (r *runner) capacityTrial(ctx context.Context, scenario string, c Contestant, budget int, mask string, rate float64, duration time.Duration, block int) (CapacityTrial, Row) {
	var row Row
	winStart := time.Now()
	before := sampleOtherCPU()
	switch scenario {
	case "S1":
		row = r.runS1(ctx, c, budget, mask, rate, duration, block, 0)
	case "S2":
		row = r.runS2(ctx, c, budget, mask, rate, duration, block, 0)
	default:
		row = Row{Contestant: c.Name, Scenario: scenario}
		invalidate(&row, "capacity search not defined for scenario")
	}
	after := sampleOtherCPU()
	row.disturbance(before, after)
	r.applyWindows(ctx, &row, winStart, time.Now())
	if row.disturbed() {
		row.Discarded = true
	}
	p99 := row.Metrics["p99_ms"]
	pass := row.Valid && !row.Discarded && p99 > 0 && p99 < 10.0
	reason := row.InvalidReason
	if row.Valid && row.Discarded {
		reason = fmt.Sprintf("discarded: other processes used %.2f cores (limit 1.0), page cache emptied %d times, TCP at its memory limit %d times", row.OtherCPUCores, row.CacheDrops, row.TCPPressures)
	} else if row.Valid && !pass {
		reason = fmt.Sprintf("p99 %.3f ms >= 10 ms", p99)
	}
	tr := CapacityTrial{
		Scenario:            scenario,
		Contestant:          c.Name,
		Block:               block,
		Rate:                rate,
		Pass:                pass,
		Reason:              reason,
		P99Ms:               p99,
		P50Ms:               row.Metrics["p50_ms"],
		Success:             row.GeneratorCount,
		Scheduled:           row.Scheduled,
		Errors:              row.Errors.Total,
		Missed:              row.Missed,
		Unfinished:          row.Unfinished,
		Duration:            row.WallSeconds,
		GenCPUShare:         row.GenCPUShare,
		UpstreamShare:       row.UpstreamShare,
		ProxyCPUShare:       row.ProxyCPUShare,
		OtherCPUCores:       row.OtherCPUCores,
		CacheDrops:          row.CacheDrops,
		WindowsOtherCores:   row.WindowsOtherCores,
		WindowsMinFreeBytes: row.WindowsMinFreeBytes,
		Discarded:           row.Discarded,
	}
	return tr, row
}

func (r *runner) findCapacity(ctx context.Context, scenario string, c Contestant, budget int) (float64, []CapacityTrial, error) {
	var trials []CapacityTrial
	var busy error // set when interference spoilt every attempt of a trial
	trial := func(rate float64, dur time.Duration, label string) (bool, Row) {
		if busy != nil {
			return false, Row{}
		}
		tr, row, err := undisturbed(func() (CapacityTrial, Row) {
			tr, row := r.capacityTrial(ctx, scenario, c, budget, "A", rate, dur, 0)
			trials = append(trials, tr)
			r.progressf("capacity %s %s %s rate=%.0f p99=%.2fms pass=%v %s", scenario, c.Name, label, rate, tr.P99Ms, tr.Pass, tr.Reason)
			return tr, row
		}, func() error { return r.waitForCalm(ctx) })
		if err != nil {
			busy = fmt.Errorf("%s %s: capacity search at %.0f req/s: %w", scenario, c.Name, rate, err)
			return false, row
		}
		return tr.Pass, row
	}

	initial := 2000.0
	if scenario == "S2" {
		initial = 500.0
	}
	rate := initial
	var lo, hi float64
	// Find a passing rate.
	for {
		pass, row := trial(rate, r.opts.CapacityDuration, "seek")
		if busy != nil {
			return 0, trials, busy
		}
		if pass {
			lo = rate
			break
		}
		if row.InvalidReason != "" && rate <= 50 {
			return 0, trials, fmt.Errorf("%s %s: no passing capacity trial: %s", scenario, c.Name, row.InvalidReason)
		}
		if rate <= 50 {
			return 0, trials, fmt.Errorf("%s %s: no passing capacity trial at <= 50 req/s", scenario, c.Name)
		}
		rate /= 2
	}
	// Grow until a trial fails.
	const maxRate = 64000.0
	for lo < maxRate {
		next := lo * 2
		if next > maxRate {
			next = maxRate
		}
		pass, _ := trial(next, r.opts.CapacityDuration, "grow")
		if busy != nil {
			return 0, trials, busy
		}
		if pass {
			lo = next
			if lo == maxRate {
				break
			}
			continue
		}
		hi = next
		break
	}
	if hi == 0 {
		hi = lo * 1.5
	}
	// Geometric refine between the highest pass and lowest fail.
	for i := 0; i < 6 && hi/lo > 1.04; i++ {
		mid := math.Round(math.Sqrt(lo*hi)/10) * 10
		if mid <= lo || mid >= hi {
			break
		}
		pass, _ := trial(mid, r.opts.CapacityDuration, "refine")
		if busy != nil {
			return 0, trials, busy
		}
		if pass {
			lo = mid
		} else {
			hi = mid
		}
	}
	// Confirm the candidate with a separate run at the confirmation duration.
	// If a long confirmation fails, pre-confirm shorter runs stepping down
	// find a stable lower candidate before paying another full confirmation.
	candidate := lo
	short := r.opts.ConfirmDuration
	if short > 5*time.Second {
		short = 5 * time.Second
	}
	for attempt := 0; attempt < 12; attempt++ {
		pass, _ := trial(candidate, r.opts.ConfirmDuration, "confirm")
		if pass {
			return candidate, trials, nil
		}
		if busy != nil {
			return 0, trials, busy
		}
		if short < r.opts.ConfirmDuration {
			for step := 0; step < 6; step++ {
				candidate = math.Floor(candidate*0.9/10) * 10
				if candidate < 10 {
					break
				}
				if ok, _ := trial(candidate, short, "preconfirm"); ok {
					break
				}
			}
		} else {
			candidate = math.Floor(candidate*0.9/10) * 10
		}
		if candidate < 10 {
			break
		}
	}
	if busy != nil {
		return 0, trials, busy
	}
	return 0, trials, fmt.Errorf("%s %s: capacity candidate did not confirm", scenario, c.Name)
}

// findSaturation is the median throughput of three closed-loop runs. The capacity
// that findCapacity returns has a latency limit, and one slow second can halve
// it: in a race session it left Rust with room to spare at twice the "capacity".
func (r *runner) findSaturation(ctx context.Context, c Contestant) (float64, error) {
	var rates []float64
	for range 3 {
		_, row, err := undisturbed(func() (CapacityTrial, Row) {
			before, start := sampleOtherCPU(), time.Now()
			row := r.runS1(ctx, c, r.opts.Budget, "A", 0, 2*r.opts.CapacityDuration, 0, 0)
			row.disturbance(before, sampleOtherCPU())
			r.applyWindows(ctx, &row, start, time.Now())
			return CapacityTrial{Discarded: row.disturbed(), Reason: fmt.Sprintf("other processes used %.2f cores", row.OtherCPUCores)}, row
		}, func() error { return r.waitForCalm(ctx) })
		if err != nil {
			return 0, fmt.Errorf("S7 %s: %w", c.Name, err)
		}
		rate := row.Metrics["throughput_rps"]
		if !row.Valid || rate <= 0 {
			return 0, fmt.Errorf("S7 %s: no saturation rate: %s", c.Name, row.InvalidReason)
		}
		rates = append(rates, rate)
	}
	median, _, _ := medianValues(rates)
	return median, nil
}

// undisturbed repeats a trial until other work on the host leaves it alone.
// Interference says nothing about the proxy, so when every attempt is disturbed
// it returns an error. Reporting a failed trial would send the search to a lower
// rate and understate the capacity.
func undisturbed(run func() (CapacityTrial, Row), wait func() error) (CapacityTrial, Row, error) {
	for attempt := 0; ; attempt++ {
		tr, row := run()
		if !tr.Discarded {
			return tr, row, nil
		}
		if attempt == maxBlockReruns {
			return tr, row, fmt.Errorf("the host is too busy: %s", tr.Reason)
		}
		if err := wait(); err != nil {
			return tr, row, err
		}
	}
}

// Reruns are few, so each one waits until the disturbance has ended.
const (
	calmProbe   = 5 * time.Second
	calmProbes  = 3                // this many quiet probes in a row
	calmMaxWait = 10 * time.Minute // then try anyway; the rerun decides
)

// waitForCalm returns when other processes have been quiet for a while.
func (r *runner) waitForCalm(ctx context.Context) error {
	if r.opts.Quick {
		return ctx.Err()
	}
	return waitQuiet(calmProbes, int(calmMaxWait/calmProbe), func() (bool, error) {
		before := sampleOtherCPU()
		start := time.Now()
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(calmProbe):
		}
		after := sampleOtherCPU()
		other := otherCores(before, after)
		if r.win != nil {
			other += r.win.sample(ctx, start, time.Now()).otherCores
		}
		return other <= maxOtherCores/2 && after.drops == before.drops, nil
	})
}

// waitQuiet probes until want probes in a row are quiet, at most limit times.
func waitQuiet(want, limit int, quiet func() (bool, error)) error {
	run := 0
	for n := 0; n < limit && run < want; n++ {
		ok, err := quiet()
		if err != nil {
			return err
		}
		if ok {
			run++
		} else {
			run = 0
		}
	}
	return nil
}
