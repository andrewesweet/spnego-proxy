package env

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckClang(t *testing.T) {
	const pgo, plain = "blood build --pgo use=x", "blood build --dev"
	const ignored, wrong = "ignores the --pgo", "want clang 19"
	for name, tc := range map[string]struct {
		tools map[string]int // file name and the version it prints
		cc    string
		build string
		want  []string // nothing: accepted
	}{
		"only 19":                 {tools: map[string]int{"clang-19": 19}, build: pgo},
		"an older one beside it":  {tools: map[string]int{"clang-18": 18, "clang-19": 19, "clang": 18}, build: pgo},
		"a newer one beside it":   {tools: map[string]int{"clang-19": 19, "clang-20": 20}, build: pgo, want: []string{wrong, "clang-20"}},
		"other names":             {tools: map[string]int{"clang-19": 19, "clang-cpp-20": 20, "clang-format-20": 20}, build: pgo},
		"100 is more than 19":     {tools: map[string]int{"clang-19": 19, "clang-100": 100}, build: pgo, want: []string{wrong, "clang-100"}},
		"no number, right":        {tools: map[string]int{"clang": 19}, build: pgo},
		"no number, wrong":        {tools: map[string]int{"clang": 18}, build: pgo, want: []string{wrong}},
		"none":                    {build: pgo, want: []string{wrong, "does not run"}},
		"name and version differ": {tools: map[string]int{"clang-19": 20}, build: pgo, want: []string{wrong}},
		"BLOOD_CC and --pgo":      {tools: map[string]int{"clang-19": 19}, cc: "clang-19", build: pgo, want: []string{ignored}},
		"BLOOD_CC, no --pgo":      {tools: map[string]int{"clang-19": 19, "clang-20": 20}, cc: "clang-19", build: plain},
		"both reasons":            {tools: map[string]int{"clang-19": 19, "clang-20": 20}, cc: "clang-20", build: pgo, want: []string{ignored, wrong}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for file, version := range tc.tools {
				script := fmt.Sprintf("#!/bin/sh\necho 'Ubuntu clang version %d.1.1 (1)'\n", version)
				if err := os.WriteFile(filepath.Join(dir, file), []byte(script), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", dir)
			t.Setenv("BLOOD_CC", tc.cc)
			err := Contestant{Name: "blood", Clang: 19}.CheckClang(t.Context(), tc.build)
			if (err != nil) != (len(tc.want) > 0) {
				t.Fatalf("err = %v, want an error: %t", err, len(tc.want) > 0)
			}
			for _, part := range tc.want {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("%q is not in: %v", part, err)
				}
			}
			for _, part := range []string{ignored, wrong} {
				if err != nil && strings.Contains(err.Error(), part) != strings.Contains(strings.Join(tc.want, "\n"), part) {
					t.Errorf("%q is a reason too much in: %v", part, err)
				}
			}
			if err := (Contestant{Name: "go"}).CheckClang(t.Context(), pgo); err != nil {
				t.Errorf("a contestant without a clang: %v", err)
			}
		})
	}
}

// The pin reaches a build. Its number is for lab/toolchains.json to say.
func TestBloodNeedsItsClang(t *testing.T) {
	c, err := LoadContestant("blood")
	if err != nil {
		t.Fatal(err)
	}
	if c.Clang == 0 {
		t.Error("lab/toolchains.json has no clang for blood")
	}
	t.Setenv("BLOOD_CC", fmt.Sprintf("clang-%d", c.Clang))
	out := filepath.Join(t.TempDir(), "proxy")
	if err := c.BuildTo(t.Context(), "release", out); err == nil || !strings.Contains(err.Error(), "BLOOD_CC") {
		t.Errorf("a release build with BLOOD_CC: %v", err)
	}
}
