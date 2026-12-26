package bench

import "testing"

func TestHelperLimitedThresholdAndGuestCPU(t *testing.T) {
	row := Row{GenCPUShare: 0.85}
	markHelperLimited(&row)
	if row.HelperLimited {
		t.Fatal("exactly 85% marked limited")
	}
	row.GenCPUShare = 0.851
	markHelperLimited(&row)
	if !row.HelperLimited {
		t.Fatal("85.1% generator not marked limited")
	}
	row = Row{UpstreamShare: 0.9}
	markHelperLimited(&row)
	if !row.HelperLimited {
		t.Fatal("90% upstream not marked limited")
	}
	a := otherCPUSample{ticks: 100, busy: 500}
	b := otherCPUSample{ticks: 100, busy: 600}
	if got := systemCPUSeconds(a, b); got != 1.0 {
		t.Fatalf("systemCPUSeconds = %v, want 1.0", got)
	}
	if got := labCPUSeconds(a, b); got != 1.0 {
		t.Fatalf("labCPUSeconds = %v, want 1.0", got)
	}
}
