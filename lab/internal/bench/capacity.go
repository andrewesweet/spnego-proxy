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
		reason = fmt.Sprintf("discarded: other processes used %.2f cores (limit 1.0), page cache emptied %d times, %d pages reclaimed, TCP at its memory limit %d times", row.OtherCPUCores, row.CacheDrops, row.ReclaimedPages, row.TCPPressures)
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
		ErrorClasses:        row.Errors,
		Missed:              row.Missed,
		Unfinished:          row.Unfinished,
		Duration:            row.WallSeconds,
		GenCPUShare:         row.GenCPUShare,
		UpstreamShare:       row.UpstreamShare,
		ProxyCPUShare:       row.ProxyCPUShare,
		OtherCPUCores:       row.OtherCPUCores,
		CacheDrops:          row.CacheDrops,
		ReclaimedPages:      row.ReclaimedPages,
		WindowsOtherCores:   row.WindowsOtherCores,
		WindowsMinFreeBytes: row.WindowsMinFreeBytes,
		Discarded:           row.Discarded,
	}
	return tr, row
}

// searchCapacity finds a confirmed rate with a tested upper rate at most 10 %
// higher that failed twice. It steps down after a failed confirmation, then
// searches up again once a lower rate is confirmed.
func searchCapacity(probe func(rate float64, dur time.Duration, label string) (CapacityTrial, error), initial, maxRate float64, capDur, confirmDur time.Duration) (float64, error) {
	quickPass := map[int]bool{}
	quickFail := map[int]bool{}
	fullFail := map[int]int{}
	var lo, hi float64
	quick := func(rate float64, label string) (bool, error) {
		tr, err := probe(rate, capDur, label)
		if err != nil {
			return false, err
		}
		key := int(math.Round(rate))
		if tr.Pass {
			quickPass[key] = true
			delete(quickFail, key)
			if rate > lo {
				lo = rate
			}
			if hi > 0 && rate >= hi {
				hi = 0
			}
		} else {
			quickFail[key] = true
			if hi == 0 || rate < hi {
				hi = rate
			}
		}
		return tr.Pass, nil
	}
	confirm := func(rate float64) (bool, error) {
		tr, err := probe(rate, confirmDur, "confirm")
		if err != nil {
			return false, err
		}
		key := int(math.Round(rate))
		if tr.Pass {
			delete(quickFail, key)
			quickPass[key] = true
			if rate > lo {
				lo = rate
			}
			if hi > 0 && rate >= hi {
				hi = 0
			}
		} else {
			fullFail[key]++
			if hi == 0 || rate < hi {
				hi = rate
			}
		}
		return tr.Pass, nil
	}

	rate := initial
	for {
		if rate < 10 {
			return 0, fmt.Errorf("no passing capacity trial at <= 50 req/s")
		}
		pass, err := quick(rate, "seek")
		if err != nil {
			return 0, err
		}
		if pass {
			break
		}
		if rate <= 50 {
			return 0, fmt.Errorf("no passing capacity trial at <= 50 req/s")
		}
		rate /= 2
	}
	for lo < maxRate {
		next := lo * 2
		if next > maxRate {
			next = maxRate
		}
		pass, err := quick(next, "grow")
		if err != nil {
			return 0, err
		}
		if pass {
			lo = next
			if lo >= maxRate {
				return 0, fmt.Errorf("no failing rate at or below %.0f req/s", maxRate)
			}
			continue
		}
		hi = next
		break
	}
	if hi == 0 {
		return 0, fmt.Errorf("no failing rate at or below %.0f req/s", maxRate)
	}
	for range 8 {
		if hi/lo <= 1.04 {
			break
		}
		mid := math.Round(math.Sqrt(lo * hi))
		if mid <= lo || mid >= hi {
			break
		}
		pass, err := quick(mid, "refine")
		if err != nil {
			return 0, err
		}
		if pass {
			lo = mid
		} else {
			hi = mid
		}
	}

	confirmed := 0.0
	candidate := lo
	for attempt := 0; attempt < 80; attempt++ {
		if confirmed == 0 {
			if candidate < 10 {
				return 0, fmt.Errorf("capacity candidate did not confirm")
			}
			pass, err := confirm(candidate)
			if err != nil {
				return 0, err
			}
			if pass {
				confirmed = candidate
				continue
			}
			next := math.Floor(candidate * 0.9)
			if next >= candidate {
				next = candidate - 1
			}
			found := false
			for step := 0; step < 8 && next >= 10; step++ {
				pass, err := quick(next, "preconfirm")
				if err != nil {
					return 0, err
				}
				if pass {
					candidate = next
					found = true
					break
				}
				next = math.Floor(next * 0.9)
				if next >= candidate {
					next = candidate - 1
				}
			}
			if !found {
				return 0, fmt.Errorf("capacity candidate did not confirm")
			}
			continue
		}
		maxUpper := math.Floor(confirmed * 1.10)
		if maxUpper <= confirmed {
			return 0, fmt.Errorf("no rate within 10%% above confirmed capacity %.0f", confirmed)
		}
		certified := false
		for key, n := range fullFail {
			r := float64(key)
			if r > confirmed && r <= maxUpper && n >= 2 {
				certified = true
				break
			}
		}
		if certified {
			return confirmed, nil
		}
		upper := maxUpper
		if hi > confirmed && hi <= maxUpper {
			upper = hi
		}
		upper = math.Round(upper)
		promoted := false
		for fullFail[int(upper)] < 2 {
			pass, err := confirm(upper)
			if err != nil {
				return 0, err
			}
			if pass {
				confirmed = upper
				promoted = true
				break
			}
		}
		if promoted {
			continue
		}
		return confirmed, nil
	}
	return 0, fmt.Errorf("capacity search did not converge")
}

func (r *runner) findCapacity(ctx context.Context, scenario string, c Contestant, budget int) (float64, []CapacityTrial, error) {
	var trials []CapacityTrial
	var busy error
	probe := func(rate float64, dur time.Duration, label string) (CapacityTrial, error) {
		if busy != nil {
			return CapacityTrial{}, busy
		}
		tr, row, err := undisturbed(func() (CapacityTrial, Row) {
			tr, row := r.capacityTrial(ctx, scenario, c, budget, "A", rate, dur, 0)
			trials = append(trials, tr)
			r.progressf("capacity %s %s %s rate=%.0f p99=%.2fms pass=%v %s", scenario, c.Name, label, rate, tr.P99Ms, tr.Pass, tr.Reason)
			return tr, row
		}, func() error { return r.waitForCalm(ctx) })
		if err != nil {
			busy = fmt.Errorf("%s %s: capacity search at %.0f req/s: %w", scenario, c.Name, rate, err)
			return tr, busy
		}
		_ = row
		return tr, nil
	}
	initial := 2000.0
	if scenario == "S2" {
		initial = 500.0
	}
	rate, err := searchCapacity(probe, initial, 64000, r.opts.CapacityDuration, r.opts.ConfirmDuration)
	if busy != nil {
		return 0, trials, busy
	}
	if err != nil {
		return 0, trials, fmt.Errorf("%s %s: %w", scenario, c.Name, err)
	}
	return rate, trials, nil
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
		if row.Valid && rate <= 0 { // S1 leaves out a rate that a helper may have limited
			row.InvalidReason = fmt.Sprintf("the generator used %.0f %% of its CPUs and the upstream %.0f %%, and %.0f %% is the limit", row.GenCPUShare*100, row.UpstreamShare*100, helperLimit*100)
		}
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
		return other <= maxOtherCores/2 && after.drops == before.drops && after.freed-before.freed <= maxReclaimedPages, nil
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
