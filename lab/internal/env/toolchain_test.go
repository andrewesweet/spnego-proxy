package env

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestAContestantChoosesItsToolchain(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	for path, text := range map[string]string{
		"lab/contestants/blood.json": `{"name":"blood","dir":".","toolchain":"0.0.30","build":{"dev":"blood --version > $OUT"}}`,
		"lab/contestants/go.json":    `{"name":"go","dir":".","build":{"dev":"true"}}`,
		"lab/toolchains.json": `[{"name":"go"},
			{"name":"blood","version":"0.0.25","env":{"BLOOD_TOOLCHAIN":"0.0.25"}},
			{"name":"blood","version":"0.0.28","env":{"BLOOD_TOOLCHAIN":"0.0.28"}},
			{"name":"blood","version":"0.0.30","env":{"BLOOD_TOOLCHAIN":"0.0.30"}}]`,
	} {
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "blood"), []byte("#!/bin/sh\necho $BLOOD_TOOLCHAIN\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LAB_ROOT", root)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("BLOOD_TOOLCHAIN", "local")

	for asked, want := range map[string]string{"blood": "0.0.30", "blood@0.0.25": "0.0.25", "blood@0.0.28": "0.0.28", "blood@0.0.30": "0.0.30"} {
		c, err := LoadContestant(asked)
		if err != nil {
			t.Fatal(err)
		}
		if c.Name != asked || c.Port != "blood" {
			t.Errorf("%s: name %q, port %q", asked, c.Name, c.Port)
		}
		out := filepath.Join(t.TempDir(), "out")
		if err := c.BuildTo(t.Context(), "dev", out); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(out); strings.TrimSpace(string(got)) != want {
			t.Errorf("%s was built with %q, want %q", asked, got, want)
		}
	}
	for _, asked := range []string{"blood@0.0.27", "blood@", "go@1.2"} {
		if _, err := LoadContestant(asked); err == nil {
			t.Errorf("%s was accepted", asked)
		}
	}
	if _, err := LoadContestant("go"); err != nil {
		t.Error(err)
	}
	if _, _, err := PinnedToolchain(filepath.Join(root, "lab", "toolchains.json"), "blood", ""); err == nil {
		t.Error("two versions and no choice were accepted")
	}
}

// The lab overrides the pin of the port, so a difference would build it with another compiler without a word.
func TestTheBloodPortAndTheLabNameTheSameToolchain(t *testing.T) {
	c, err := LoadContestant("blood")
	if err != nil {
		t.Fatal(err)
	}
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(root, c.Dir, "package.blood"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*toolchain: "(.*)"`).FindSubmatch(manifest)
	if m == nil || string(m[1]) != c.Toolchain {
		t.Errorf("package.blood pins %q, lab/contestants/blood.json has %q", m, c.Toolchain)
	}
}
