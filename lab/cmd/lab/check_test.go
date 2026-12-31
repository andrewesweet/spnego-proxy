package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func TestCheckStepsInsistsOnEveryGate(t *testing.T) {
	full := []env.Step{{Name: "format", Run: "true"}, {Name: "lint", Run: "true"}, {Name: "test", Run: "true"}}
	if err := checkSteps(full); err != nil {
		t.Errorf("complete gate refused: %v", err)
	}
	if err := checkSteps(full[:2]); err == nil {
		t.Error("a gate without tests was accepted")
	}
	if err := checkSteps(append(full[:2:2], env.Step{Name: "test"})); err == nil {
		t.Error("an empty test step was accepted")
	}
}

func TestCheckToolchain(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pins.json")
	if err := os.WriteFile(file, []byte(`[{"name":"x","run":"echo x 1.2.3 stable","want":"x 1.2.3 "},{"name":"y","run":"echo y 1.2.30","want":"y 1.2.3 "}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, ok := range map[string]bool{"x": true, "y": false, "unpinned": false} {
		if err := checkToolchain(file, env.Contestant{Port: name}, "."); (err == nil) != ok {
			t.Errorf("%s: err = %v, want ok = %v", name, err, ok)
		}
	}
}
