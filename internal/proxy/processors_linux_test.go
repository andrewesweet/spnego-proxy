package proxy

import (
	"testing"
	"time"
)

func TestProcessorPlan(t *testing.T) {
	now := time.Now()
	p := &processorPlan{limit: 6, using: 1}
	for i, step := range []struct {
		after time.Duration
		load  float64
		want  int
	}{
		{0, 0.1, 1},
		{processorsLook, 0.59, 1},
		{processorsLook, 0.61, 2}, // at once
		{processorsLook, 1.5, 4},
		{processorsLook, 3.9, 6}, // not above the limit
		{processorsLook, 6, 6},
		{processorsLook, 1.1, 6}, // the calm begins
		{processorsCalmFor / 2, 1.1, 6},
		{processorsLook, 1.3, 6}, // and is over
		{processorsCalmFor / 2, 1.1, 6},
		{processorsCalmFor - 1, 1.1, 6},
		{1, 1.1, 3},
		{processorsLook, 0, 3},
		{processorsCalmFor, 0, 2},
		{processorsLook, 0.39, 2},
		{processorsCalmFor, 0.41, 2}, // one would be busy soon
		{processorsLook, 0.39, 2},
		{processorsCalmFor, 0.39, 1},
		{processorsLook, 0, 1},
		{processorsCalmFor, 0, 1},
	} {
		now = now.Add(step.after)
		got := p.next(now, step.load)
		if got != step.want {
			t.Fatalf("step %d: %d processors for a load of %v, want %d", i, got, step.load, step.want)
		}
		if got != p.using {
			p.using, p.calmSince = got, time.Time{}
		}
	}
}

func TestProcessCPUGrows(t *testing.T) {
	before := processCPU()
	for start := time.Now(); time.Since(start) < 20*time.Millisecond; { //nolint:revive // it burns time
	}
	if used := processCPU() - before; used < 5*time.Millisecond {
		t.Errorf("20 ms of work took %v of processor time", used)
	}
}
