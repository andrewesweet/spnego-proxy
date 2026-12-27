package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestHandicapEvidence(t *testing.T) {
	const rounds = 1234
	marker := fmt.Sprintf("lab-burn %d\n", burn(rounds))
	for _, tc := range []struct{ name, output, want string }{
		{"no burn", "listening\n", "did not run"},
		{"only the first GET", marker, "count 1 for 4"},
		{"wrong work", strings.Repeat("lab-burn 0\n", probeRequests), "wrong result"},
		{"extra burn", strings.Repeat(marker, probeRequests+1), "count 5 for 4"},
		{"every GET", "listening\n" + strings.Repeat(marker, probeRequests), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkBurns([]byte(tc.output), rounds)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}
