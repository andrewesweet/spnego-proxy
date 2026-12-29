package contract

import "testing"

func TestExitCode(t *testing.T) {
	result := func(priority, gate, verdict string) CatalogueResult {
		return CatalogueResult{Priority: priority, Gate: gate, Verdict: verdict}
	}
	pass := result("P0", "wire", VerdictPass)
	for _, c := range []struct {
		name string
		with CatalogueResult
		want int
	}{
		{"all pass", pass, 0},
		{"P0 fails", result("P0", "wire", VerdictFail), 1},
		{"P1 fails", result("P1", "wire", VerdictFail), 1},
		{"P2 fails", result("P2", "wire", VerdictFail), 1},
		{"P1 not measured", result("P1", "wire", VerdictNotMeasured), ExitNotMeasured},
		{"P0 without a case", result("P0", "wire", VerdictNotCovered), 3},
		{"native has no case here", result("P0", "native", VerdictNotCovered), 0},
	} {
		report := &RunReport{Results: []CatalogueResult{pass, c.with}}
		if got := report.ExitCode(); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
	both := &RunReport{Results: []CatalogueResult{result("P1", "wire", VerdictNotMeasured), result("P2", "wire", VerdictFail)}}
	if got := both.ExitCode(); got != 1 {
		t.Errorf("a failure beside a gap: got %d, want 1", got)
	}
}
