package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewesweet/spnego-proxy/lab/internal/contract"
	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func TestCheckNativeNeedsProofThatTheTestRan(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check env.NativeCheck
		ok    bool
	}{
		{"ran and passed", env.NativeCheck{Run: "echo '--- PASS: TestA (0.1s)'", Expect: []string{"--- PASS: TestA "}}, true},
		{"filter matched nothing", env.NativeCheck{Run: "echo 'ok, no tests to run'", Expect: []string{"--- PASS: TestA "}}, false},
		{"command failed", env.NativeCheck{Run: "echo '--- PASS: TestA '; exit 1", Expect: []string{"--- PASS: TestA "}}, false},
		{"no proof asked for", env.NativeCheck{Run: "true"}, false},
	} {
		if err := checkNative(t.Context(), t.TempDir(), nil, tc.check); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok = %v", tc.name, err, tc.ok)
		}
	}
}

func TestNativeCredentialChecks(t *testing.T) {
	cat, err := contract.LoadCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("../../contestants/*.json")
	if err != nil || len(files) < 3 {
		t.Fatalf("contestants: %v, %v", files, err)
	}
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".json")
		c, err := env.LoadContestant(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"FEAT-RULE-67", "FEAT-RULE-68", "FEAT-RULE-69"} {
			entry := cat.ByID[id]
			exempt := id == "FEAT-RULE-67" && name != "go"
			check, ok := c.Native[id]
			if entry.Gate != "native" || (entry.NotApplicable[name] != "") != exempt || ok && exempt || ok && (check.Run == "" || len(check.Expect) == 0) {
				t.Errorf("%s %s: wrong applicability or missing test proof", name, id)
			}
		}
	}
}
