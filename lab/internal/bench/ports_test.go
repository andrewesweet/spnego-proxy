package bench

import (
	"strings"
	"testing"
)

func TestSlowBindsKeepOneAddress(t *testing.T) {
	for _, tc := range []struct {
		name    string
		binds   []float64
		sources int
	}{
		{"Linux", []float64{0.009, 0.009, 0.010}, 4},
		{"WSL", []float64{10.2, 9.8, 0.6}, 1},
		{"one slow bind", []float64{0.009, 30, 0.009}, 4},
		{"at the limit", []float64{0.5}, 4},
		{"over the limit", []float64{0.501}, 1},
	} {
		if got, _ := sourcesFor(tc.binds); got != tc.sources {
			t.Errorf("%s: %d addresses, want %d", tc.name, got, tc.sources)
		}
	}
}

func TestReportNamesTheOneAddress(t *testing.T) {
	for want, row := range map[bool]Row{true: {Sources: 1, BindMs: 10.2}, false: {Sources: 4, BindMs: 0.009}} {
		var b strings.Builder
		renderSources(&b, []Row{{}, row})
		if got := strings.Contains(b.String(), "one address") && strings.Contains(b.String(), "10.20 ms"); got != want {
			t.Errorf("%d addresses: %q", row.Sources, b.String())
		}
	}
}

func TestBindsAreTimed(t *testing.T) {
	took, err := timeBinds(3)
	if err != nil || len(took) != 3 || took[0] <= 0 {
		t.Errorf("%v, %v", took, err)
	}
}
