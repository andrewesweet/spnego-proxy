package contract

import (
	"math"
	"os"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func idleCPUGoodSample() idleCPUSample {
	return idleCPUSample{
		Tunnels:        idleCPUTunnels,
		Elapsed:        idleCPUWindow,
		CPUStart:       10.00,
		CPUEnd:         10.00,
		CPUs:           4,
		RunnableBefore: 1,
		RunnableAfter:  1,
		FDHeadroom:     idleCPURequiredFDHeadroom(),
	}
}

func TestIdleTunnelCPUJudgeGoodControls(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*idleCPUSample)
	}{
		{"no CPU used", func(s *idleCPUSample) {}},
		{"4 ticks below budget", func(s *idleCPUSample) { s.CPUEnd = s.CPUStart + 0.04 }},
		{"7 ticks of CPU", func(s *idleCPUSample) { s.CPUEnd = s.CPUStart + 0.07 }},
		{"small scheduling delay", func(s *idleCPUSample) { s.Elapsed = idleCPUWindow + 20*time.Millisecond }},
		{"load at threshold", func(s *idleCPUSample) {
			s.RunnableBefore = 8
			s.RunnableAfter = 8
		}},
		{"exact descriptor headroom", func(s *idleCPUSample) { s.FDHeadroom = idleCPURequiredFDHeadroom() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := idleCPUGoodSample()
			tc.edit(&s)
			if err := judgeIdleTunnelCPU(s); err != nil {
				t.Fatalf("good control rejected: %v", err)
			}
		})
	}
}

func TestIdleTunnelCPUJudgeCatchesPlantedFaults(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*idleCPUSample)
	}{
		{"13 ticks of CPU", func(s *idleCPUSample) { s.CPUEnd = s.CPUStart + 0.13 }},
		{"20 ticks of CPU", func(s *idleCPUSample) { s.CPUEnd = s.CPUStart + 0.20 }},
		{"half a core", func(s *idleCPUSample) { s.CPUEnd = s.CPUStart + 2.50 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := idleCPUGoodSample()
			tc.edit(&s)
			err := judgeIdleTunnelCPU(s)
			if err == nil {
				t.Fatal("planted fault passed the judge")
			}
			if isNotMeasured(err) {
				t.Fatalf("planted fault reported NOT-MEASURED instead of FAIL: %v", err)
			}
		})
	}
}

func TestIdleTunnelCPUJudgeReportsNotMeasured(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*idleCPUSample)
	}{
		{"one tick above budget", func(s *idleCPUSample) { s.CPUEnd = s.CPUStart + 0.11 }},
		{"one tick below budget", func(s *idleCPUSample) { s.CPUEnd = s.CPUStart + 0.09 }},
		{"exactly at budget", func(s *idleCPUSample) { s.CPUEnd = s.CPUStart + 0.10 }},
		{"fractional tick", func(s *idleCPUSample) { s.CPUEnd = s.CPUStart + 0.005 }},
		{"negative CPU", func(s *idleCPUSample) { s.CPUEnd = s.CPUStart - 0.01 }},
		{"NaN CPU", func(s *idleCPUSample) { s.CPUEnd = math.NaN() }},
		{"infinite CPU", func(s *idleCPUSample) { s.CPUStart = math.Inf(1) }},
		{"short window", func(s *idleCPUSample) { s.Elapsed = idleCPUWindow - time.Millisecond }},
		{"stretched window", func(s *idleCPUSample) { s.Elapsed = idleCPUWindow + idleCPUWindowSlack + time.Millisecond }},
		{"runnable before", func(s *idleCPUSample) { s.RunnableBefore = 9 }},
		{"runnable after", func(s *idleCPUSample) { s.RunnableAfter = 9 }},
		{"unknown CPUs", func(s *idleCPUSample) { s.CPUs = 0 }},
		{"limited descriptors", func(s *idleCPUSample) { s.FDHeadroom = idleCPURequiredFDHeadroom() - 1 }},
		{"wrong tunnel count", func(s *idleCPUSample) { s.Tunnels = idleCPUTunnels - 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := idleCPUGoodSample()
			tc.edit(&s)
			err := judgeIdleTunnelCPU(s)
			if err == nil {
				t.Fatal("unreliable sample passed the judge")
			}
			if !isNotMeasured(err) {
				t.Fatalf("unreliable sample reported FAIL instead of NOT-MEASURED: %v", err)
			}
		})
	}
}

func TestIdleCPUDescriptorHeadroom(t *testing.T) {
	for _, tc := range []struct {
		name string
		soft uint64
		open int
		want int
	}{
		{"plenty", 1024, 100, 924},
		{"infinite", ^uint64(0), 100, 1 << 20},
		{"large", 1 << 22, 100, 1 << 20},
		{"at limit", 100, 100, 0},
		{"over limit", 100, 120, 0},
		{"negative open", 1024, -1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := idleCPUFDHeadroom(tc.soft, tc.open); got != tc.want {
				t.Fatalf("headroom(%d, %d) = %d, want %d", tc.soft, tc.open, got, tc.want)
			}
		})
	}
}

func TestProcessCPUSecondsUsable(t *testing.T) {
	v, err := env.ProcessCPUSeconds(os.Getpid())
	if err != nil {
		t.Fatalf("ProcessCPUSeconds(self): %v", err)
	}
	if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		t.Fatalf("ProcessCPUSeconds(self) = %v, want a finite non-negative value", v)
	}
	ticks := v / idleCPUTickSeconds
	if math.Abs(ticks-math.Round(ticks)) > 1e-6 {
		t.Errorf("ProcessCPUSeconds(self) = %v, want a whole number of 10 ms ticks", v)
	}
	if _, err := env.ProcessCPUSeconds(0); err == nil {
		t.Error("ProcessCPUSeconds(0) succeeded, want an error")
	}
}
