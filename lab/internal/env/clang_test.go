package env

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckClang(t *testing.T) {
	const wrong = "want clang 19"
	for name, tc := range map[string]struct {
		tools map[string]int // file name and the version it prints
		cc    string
		want  []string // nothing: accepted
	}{
		"only 19":                 {tools: map[string]int{"clang-19": 19}},
		"an older one beside it":  {tools: map[string]int{"clang-18": 18, "clang-19": 19, "clang": 18}},
		"a newer one beside it":   {tools: map[string]int{"clang-19": 19, "clang-20": 20}, want: []string{wrong, "clang-20"}},
		"other names":             {tools: map[string]int{"clang-19": 19, "clang-cpp-20": 20, "clang-format-20": 20}},
		"100 is more than 19":     {tools: map[string]int{"clang-19": 19, "clang-100": 100}, want: []string{wrong, "clang-100"}},
		"no number, right":        {tools: map[string]int{"clang": 19}},
		"no number, wrong":        {tools: map[string]int{"clang": 18}, want: []string{wrong}},
		"none":                    {want: []string{wrong, "does not run"}},
		"name and version differ": {tools: map[string]int{"clang-19": 20}, want: []string{wrong}},
		"BLOOD_CC, right":         {tools: map[string]int{"clang-19": 19, "clang-20": 20}, cc: "clang-19"},
		"BLOOD_CC, wrong":         {tools: map[string]int{"clang-19": 19, "clang-18": 18}, cc: "clang-18", want: []string{wrong, "BLOOD_CC"}},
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
			err := Contestant{Name: "blood", Clang: 19}.CheckClang(t.Context())
			if (err != nil) != (len(tc.want) > 0) {
				t.Fatalf("err = %v, want an error: %t", err, len(tc.want) > 0)
			}
			for _, part := range tc.want {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("%q is not in: %v", part, err)
				}
			}
			if err := (Contestant{Name: "go"}).CheckClang(t.Context()); err != nil {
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
	other := filepath.Join(t.TempDir(), "clang")
	if err := os.WriteFile(other, fmt.Appendf(nil, "#!/bin/sh\necho 'clang version %d.1.0'\n", c.Clang-1), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BLOOD_CC", other)
	out := filepath.Join(t.TempDir(), "proxy")
	if err := c.BuildTo(t.Context(), "release", out); err == nil || !strings.Contains(err.Error(), "want clang") {
		t.Errorf("a release build with another clang: %v", err)
	}
}
