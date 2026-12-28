package bench

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func diagnosticSession(t *testing.T, scenario string, generatorShare float64, metrics func(name string) map[string]float64) string {
	t.Helper()
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "rows.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for block := range 6 {
		for _, name := range []string{"quick", "slow"} {
			row := Row{Scenario: scenario, Version: scenarioVersions[scenario], Block: block, Contestant: name, Budget: 1, GitRevision: "r1", Valid: true,
				WallSeconds: 4, GenCPUShare: 0.5, Metrics: metrics(name)}
			if name == "quick" {
				row.WallSeconds, row.GenCPUShare = 3, generatorShare
			}
			if err := writeJSONLine(f, row); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

// The time comes from the wall clock of the row, so sessions from before the
// metric have it too, and a busy generator marks it without removing it.
func TestTransferTimeSurvivesABusyGenerator(t *testing.T) {
	cpu := func(string) map[string]float64 { return map[string]float64{"cpu_sec_per_gib": 1} }
	for share, mark := range map[float64]string{
		0.5: "| - |",
		0.8: "| quick limited by the generator in 6 of 6 rows |",
	} {
		dir := diagnosticSession(t, "S4", share, cpu)
		report, err := PoolReport([]string{dir}, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := "| transfer_s | quick/slow | 6 | 0.750 (-25.0%) | [0.750, 0.750] " + mark
		if !strings.Contains(report, want) {
			t.Errorf("generator at %.0f%%: no %q in\n%s", share*100, want, report)
		}
	}
}

func TestPSSHasNoWinner(t *testing.T) {
	dir := diagnosticSession(t, "S5", 0.5, func(name string) map[string]float64 {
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
		dir := diagnosticSession(t, "S8", 0.5, func(string) map[string]float64 { return map[string]float64{"startup_ms": 1} })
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
