package trace

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A constructor that fails leaves nothing behind: no file and no KDC.
func TestFailedConstructorsCleanUp(t *testing.T) {
	if _, err := exec.LookPath("krb5kdc"); err != nil {
		t.Skip("there is no krb5kdc")
	}
	broken := filepath.Join(t.TempDir(), "proxy")
	if err := os.WriteFile(broken, []byte("#!/bin/sh\necho no flags\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, start := range map[string]func(Options) error{
		"tunnel":  func(o Options) error { _, err := NewRig(t.Context(), o); return err },
		"breaker": func(o Options) error { _, err := NewBreakerRig(t.Context(), o); return err },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("TMPDIR", dir)
			if start(Options{Bin: broken}) == nil {
				t.Fatal("no error")
			}
			left, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range left {
				t.Errorf("%s stays behind", e.Name())
			}
			list, _ := filepath.Glob("/proc/[0-9]*/environ")
			for _, file := range list {
				if data, _ := os.ReadFile(file); strings.Contains(string(data), dir) && filepath.Dir(file) != "/proc/"+strings.TrimSpace(pid()) {
					cmd, _ := os.ReadFile(filepath.Join(filepath.Dir(file), "cmdline"))
					t.Errorf("a process stays behind: %q", cmd)
				}
			}
		})
	}
}

func pid() string { p, _ := os.Readlink("/proc/self"); return p }
