package env

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestLockHelper is the child process of the tests below.
func TestLockHelper(t *testing.T) {
	path := os.Getenv("LOCK_HELPER_PATH")
	if path == "" {
		t.Skip("runs only as a child process")
	}
	unlock, err := lockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

func helper(t *testing.T, path string, wrap ...string) *exec.Cmd {
	args := append(wrap, os.Args[0], "-test.run=^TestLockHelper$")
	cmd := exec.CommandContext(t.Context(), args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "LOCK_HELPER_PATH="+path)
	return cmd
}

func finishes(t *testing.T, cmd *exec.Cmd, within time.Duration) bool {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		return true
	case <-time.After(within):
		return false
	}
}

func TestLockInsideFlockDoesNotWaitForItsParent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	// The shell keeps flock's own process in the chain, as a script would.
	cmd := helper(t, path, "flock", path, "sh", "-c", `"$@"; exit $?`, "sh")
	if !finishes(t, cmd, 10*time.Second) {
		t.Fatal("lab run inside flock waits for the lock its parent holds")
	}
}

func TestLockWaitsForAnotherRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	unlock, err := lockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cmd := helper(t, path)
	if finishes(t, cmd, time.Second) {
		t.Fatal("a second run took a lock that was held")
	}
	unlock()
	second, err := lockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	second()
}

func TestLockSerialises(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	unlock1, err := lockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan func(), 1)
	go func() {
		u, err := lockFile(path)
		if err != nil {
			got <- nil
			return
		}
		got <- u
	}()
	select {
	case <-got:
		t.Fatal("second Lock returned while first was held")
	case <-time.After(150 * time.Millisecond):
	}
	unlock1()
	unlock1() // idempotent
	select {
	case u := <-got:
		if u == nil {
			t.Fatal("second Lock failed")
		}
		u()
	case <-time.After(2 * time.Second):
		t.Fatal("second Lock did not return after unlock")
	}
}
