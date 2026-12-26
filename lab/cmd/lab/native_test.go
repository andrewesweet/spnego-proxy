package main

import (
	"testing"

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
		if err := checkNative(t.Context(), t.TempDir(), tc.check); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok = %v", tc.name, err, tc.ok)
		}
	}
}
