package bench

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func diagnosticSession(t *testing.T, scenario string, metrics func(name string) map[string]float64) string {
	t.Helper()
	var rows []Row
	for block := range 6 {
		for _, name := range []string{"quick", "slow"} {
			rows = append(rows, Row{Scenario: scenario, Version: scenarioVersions[scenario], Block: block, Contestant: name, Budget: 1, GitRevision: "r1", Valid: true, Metrics: metrics(name)})
		}
	}
	return plantedSession(t, rows)
}

// The time comes from the wall clock of the row, so sessions from before the
// metric have it too, and a busy generator marks it without removing it.
func TestTransferTime(t *testing.T) {
	const ratio = "| transfer_s | quick/slow | 6 | 0.750 (-25.0%) | [0.750, 0.750] |"
	for _, c := range []struct {
		name        string
		budget      int
		quick, slow float64
		judged      bool
		note        string
	}{
		{"one core", 1, 0.5, 0.5, false, ""},
		{"one core, limited", 1, 0.8, 0.5, false, "quick was limited by the generator in 6 of 6 rows, so its time is an upper bound. A gain of quick is at least"},
		{"two cores", 2, 0.5, 0.5, true, ""},
		{"two cores, limited", 2, 0.5, 0.8, true, "slow was limited by the generator in 6 of 6 rows, so its time is an upper bound. A gain of slow is at least"},
		{"two cores, both limited", 2, 0.8, 0.8, true, "A tie between them says nothing"},
	} {
		rows := plantedS4(c.budget, c.quick, c.slow)
		dir := plantedSession(t, rows)
		report, err := PoolReport([]string{dir}, nil)
		if err != nil {
			t.Fatal(err)
		}
		claims, diagnostics, ok := strings.Cut(report, "### S4 paired diagnostics (no winner)")
		if !ok {
			t.Fatalf("%s: no paired diagnostics", c.name)
		}
		judged, shown := diagnostics, claims
		if c.judged {
			judged, shown = claims, diagnostics
		}
		if !strings.Contains(judged, ratio) || strings.Contains(shown, "| transfer_s | quick/slow |") {
			t.Errorf("%s: the time is in the wrong table\n%s", c.name, report)
		}
		if strings.Contains(claims, "| cpu_sec_per_gib | quick/slow |") == c.judged || strings.Contains(report, "| gib_per_s | quick/slow |") == c.judged {
			t.Errorf("%s: wrong claims beside the time\n%s", c.name, report)
		}
		round, err := Report([]string{"p=" + dir}, ReportOptions{Pair: [2]string{"quick", "slow"}, Metrics: []string{"p/S4/" + claimMetrics("S4", c.budget)[0]}})
		if err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{"race": report, "round": round} {
			if c.note == "" && strings.Contains(text, "with a helper at") || !strings.Contains(text, c.note) {
				t.Errorf("%s, %s: want the note %q in\n%s", c.name, name, c.note, text)
			}
		}
		if got := strings.Contains(round, "| p/S4/transfer_s | lower |"); got != c.judged {
			t.Errorf("%s: the round judges the time: %t", c.name, got)
		}
		if !c.judged {
			continue
		}
		// A busy helper leaves the ratio and the check for harm, but no winner.
		race, gain := "| WIN | quick |", "| exploratory | exploratory |"
		if c.note != "" {
			race, gain = "| not ranked | - |", "| not ranked | exploratory |"
		}
		if !hasLine(claims, "| transfer_s | quick/slow |", race) {
			t.Errorf("%s: want %q for the time in\n%s", c.name, race, claims)
		}
		if !hasLine(round, "| p/S4/transfer_s | lower |", gain) {
			t.Errorf("%s: want %q for the time in\n%s", c.name, gain, round)
		}
	}
}

func hasLine(text, start, end string) bool {
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, start) && strings.HasSuffix(strings.TrimSpace(line), end) {
			return true
		}
	}
	return false
}

func plantedS4(budget int, quickShare, slowShare float64) (rows []Row) {
	for block := range 6 {
		for _, name := range []string{"quick", "slow"} {
			row := Row{Scenario: "S4", Version: scenarioVersions["S4"], Block: block, Contestant: name, Budget: budget, GitRevision: "r1", Valid: true,
				WallSeconds: 4, GenCPUShare: slowShare, Metrics: map[string]float64{"cpu_sec_per_gib": 1, "gib_per_s": 16}}
			if name == "quick" {
				row.WallSeconds, row.GenCPUShare = 3, quickShare
			}
			rows = append(rows, row)
		}
	}
	return rows
}

func TestPSSHasNoWinner(t *testing.T) {
	dir := diagnosticSession(t, "S5", func(name string) map[string]float64 {
		pss := 10.0
		if name == "slow" {
			pss = 40
		}
		return map[string]float64{"idle_pss_mib": pss, "active_pss_mib": pss, "echo_p50_ms": pss, "idle_cgroup_mib": 30, "active_cgroup_mib": 30}
	})
	report, err := PoolReport([]string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	claims, diagnostics, ok := strings.Cut(report, "### S5 paired diagnostics (no winner)")
	if !ok {
		t.Fatal("no paired diagnostics")
	}
	for _, metric := range []string{"idle_pss_mib", "active_pss_mib", "echo_p50_ms"} {
		if strings.Contains(claims, "| "+metric+" | quick/slow |") {
			t.Errorf("%s is judged", metric)
		}
		if !strings.Contains(diagnostics, "| "+metric+" | quick/slow | 6 | 0.250 (-75.0%) |") {
			t.Errorf("no ratio of %s", metric)
		}
	}
	if !strings.Contains(claims, "| active_cgroup_mib | quick/slow | 6 |") {
		t.Error("the control group is not judged")
	}
}

func TestLabRevision(t *testing.T) {
	const sum = "0123456789abcdef0123"
	stamp := func(modified string) []debug.BuildSetting {
		return []debug.BuildSetting{{Key: "vcs.revision", Value: "r1"}, {Key: "vcs.modified", Value: modified}}
	}
	for want, settings := range map[string][]debug.BuildSetting{
		"r1":                               stamp("false"),
		"r1+dirty.sha256:0123456789abcdef": stamp("true"),
		"sha256:0123456789abcdef":          nil,
	} {
		if got := revisionFrom(settings, sum); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// One lab program can start helpers from two checkouts.
func TestPoolRefusesOtherHelpers(t *testing.T) {
	session := func(helper string) string {
		dir := diagnosticSession(t, "S8", func(string) map[string]float64 { return map[string]float64{"startup_ms": 1} })
		if helper == "" {
			return dir
		}
		bin := filepath.Join(dir, "helper")
		if err := os.WriteFile(bin, []byte(helper), 0o600); err != nil {
			t.Fatal(err)
		}
		same := filepath.Join(t.TempDir(), "proxy")
		if err := os.WriteFile(same, []byte("proxy"), 0o600); err != nil {
			t.Fatal(err)
		}
		opts := Options{WorkDir: dir, Blocks: 6, Scenarios: []string{"S8"}, LoadgenBin: bin, UpstreamdBin: bin,
			Contestants: []Contestant{{Name: "quick", Bin: same}, {Name: "slow", Bin: same}}}
		if err := writePlan(opts); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	if _, err := PoolReport([]string{session("one"), session("one")}, nil); err != nil {
		t.Errorf("equal helpers: %v", err)
	}
	if _, err := PoolReport([]string{session("one"), session("two")}, nil); err == nil || !strings.Contains(err.Error(), "another generator or upstream") {
		t.Errorf("other helpers: got %v", err)
	}
}
