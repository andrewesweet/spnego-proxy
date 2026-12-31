package bench

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckUnlocked(t *testing.T) {
	t.Setenv("LAB_GENERATOR_CPUS", "0")
	t.Setenv("LAB_UPSTREAM_CPUS", "0")
	if online, err := onlineCPUs(); err != nil || haveCPUs(online, "0,2") != nil {
		t.Skip("needs the CPUs 0 and 2")
	}
	for _, c := range []struct {
		scenario string
		s1, s2   float64
		refused  string
	}{
		{"S1", 500, 0, ""},
		{"S2", 0, 50, ""},
		{"S5", 0, 0, ""},
		{"S6", 500, 0, ""},
		{"S8", 0, 0, ""},
		{"S1", 0, 50, "needs -rate-s1"},
		{"S2", 500, 0, "needs -rate-s2"},
		{"S6", 0, 50, "needs -rate-s1"},
		{"S1max", 500, 0, "needs the lock"},
		{"S1wrk", 500, 0, "needs the lock"},
		{"S3", 500, 50, "needs the lock"},
		{"S4", 500, 50, "needs the lock"},
		{"S5burst", 500, 50, "needs the lock"},
		{"S7", 500, 50, "needs the lock"},
	} {
		opts := Options{Scenarios: []string{c.scenario}, FixedRates: map[string]float64{"S1": c.s1, "S2": c.s2}}
		if err := Check(opts); err != nil {
			t.Errorf("%+v with the lock: %v", c, err)
		}
		opts.Unlocked = true
		err := Check(opts)
		if (err == nil) != (c.refused == "") || err != nil && !strings.Contains(err.Error(), c.refused) {
			t.Errorf("%+v without the lock: %v", c, err)
		}
	}
	if err := Check(Options{Unlocked: true, Pairs: [][2]string{{"a", "b"}}}); err == nil {
		t.Error("an unlocked run may compare a pair")
	}
}

func TestUnlockedRowsAreMarkedAndNotCompared(t *testing.T) {
	light := Row{Valid: true, WallSeconds: 5, ProxyCPU: 2, GeneratorCPU: 1.5, UpstreamCPU: 1}
	heavy := light
	heavy.ProxyCPU = 4
	light.markUnlocked()
	heavy.markUnlocked()
	if !light.Unlocked || !light.Valid || !heavy.Unlocked || heavy.Valid {
		t.Errorf("light %+v, heavy %+v", light, heavy)
	}
	data, err := json.Marshal(light)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rows.jsonl"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Report([]string{dir}, ReportOptions{}); err == nil || !strings.Contains(err.Error(), "LAB_NO_LOCK") {
		t.Errorf("lab report took an unlocked row: %v", err)
	}
}

func TestCompilerVersionOfTheContestant(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	write := func(path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(bin, "blood"), "#!/bin/sh\ncat pin 2>/dev/null || echo default\n", 0o755)
	write(filepath.Join(root, "lab", "contestants", "blood.json"), `{"name":"blood","dir":"ports/blood","build":{"dev":"true"}}`, 0o644)
	write(filepath.Join(root, "lab", "toolchains.json"), `[]`, 0o644)
	write(filepath.Join(root, "ports", "blood", "pin"), "pinned\n", 0o644)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("LAB_ROOT", root)
	if _, versions := collectVersions(t.Context(), root); versions["blood"] != "pinned" {
		t.Errorf("got %q, want the version in the directory of the contestant", versions["blood"])
	}

	write(filepath.Join(bin, "blood"), "#!/bin/sh\necho ${BLOOD_TOOLCHAIN:-none}\n", 0o755)
	write(filepath.Join(root, "lab", "contestants", "blood.json"), `{"dir":"ports/blood","toolchain":"1","build":{"dev":"true"}}`, 0o644)
	write(filepath.Join(root, "lab", "toolchains.json"), `[{"name":"blood","version":"1","env":{"BLOOD_TOOLCHAIN":"one"}},
		{"name":"blood","version":"2","env":{"BLOOD_TOOLCHAIN":"two"}}]`, 0o644)
	_, versions := collectVersions(t.Context(), root, Contestant{Settings: "blood@2"}, Contestant{Settings: "blood"})
	if versions["blood"] != "one" || versions["blood@2"] != "two" {
		t.Errorf("got %q, want the version of each compiler that is named", versions)
	}
}
