package env

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A proxy that gets "$WORKERS" itself may refuse to start, and the lab must
// say so at once instead of calling it slow.
func TestTimeStartupExpandsTheEnvironmentAndNoticesAnExit(t *testing.T) {
	dir := t.TempDir()
	seen := filepath.Join(dir, "seen")
	bin := filepath.Join(dir, "proxy")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$THREADS\" > '"+seen+"'\nexit 3\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx := WithEnv(t.Context(), map[string]string{"THREADS": "$WORKERS"})
	start := time.Now()
	_, err := TimeStartup(ctx, bin, &KDC{}, "127.0.0.1:1", Limits{CPUs: "0", Workers: 2})
	if err == nil || !strings.Contains(err.Error(), "exit status 3") {
		t.Errorf("err = %v, want the exit status", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("noticed the exit after %v", took)
	}
	if got, _ := os.ReadFile(seen); string(got) != "2\n" {
		t.Errorf("THREADS = %q, want 2", got)
	}
}
