package main

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSignalDuringStartDrains sends SIGTERM as soon as the listener accepts
// connections. The proxy's stderr is a full pipe, so the proxy waits in the
// write of its "listening" line, however fast the machine is. That must be its
// first line: without -spn it would log earlier, and never listen.
func TestSignalDuringStartDrains(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no SIGTERM")
	}
	bin := filepath.Join(t.TempDir(), "spnego-proxy")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".").CombinedOutput(); err != nil { //nolint:gosec // G204: fixed build command; output path comes from t.TempDir().
		t.Fatalf("build CLI: %v\n%s", err, out)
	}
	logs, stderr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logs.Close() }()
	defer func() { _ = stderr.Close() }()
	// A write that starts after its deadline writes nothing. One that starts in
	// time ends only when the pipe is full.
	for n := 0; n == 0; {
		if err := stderr.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if n, err = stderr.Write(make([]byte, 1<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("filling the pipe: %v, want a timeout", err)
		}
	}

	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := free.Addr().String()
	_ = free.Close()
	cmd := exec.CommandContext(t.Context(), bin, "-addr", addr, "-proxy", "127.0.0.1:1", "-user", "alice", "-realm", "TEST.REALM", "-spn", "HTTP/proxy.example", //nolint:gosec // G204: binary built above in t.TempDir(); arguments are fixed test values.
		"-config", writeFile(t, "krb5.conf", minimalKrb5Conf, 0o600), "-password-file", writeFile(t, "pw", "secret\n", 0o600))
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { // for a test that fails early
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	_ = stderr.Close() // the proxy has its own copy
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond) // some systems drop what others refuse
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the proxy does not listen: %v", err)
		}
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := logs.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(logs)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the proxy ended with %v, want exit 0", err)
	}
	if text := strings.TrimLeft(string(out), "\x00"); !strings.Contains(text, "all connections drained") {
		t.Errorf("no drain in the log:\n%s", text)
	}
}
