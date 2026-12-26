// Package verifier builds and runs the MIT GSSAPI token acceptor embedded in
// this package. It is independent of contestant code and of gokrb5.
package verifier

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

//go:embed csrc/verify.c
var source []byte

// Build compiles verify.c into a per-user cache directory and returns the
// binary path. Concurrent callers in this and other processes are serialised
// with a flock; a complete binary is published with rename.
func Build() (string, error) {
	sum := sha256.Sum256(source)
	cache, err := os.UserCacheDir()
	if err != nil || cache == "" {
		cache = os.TempDir()
	}
	dir := filepath.Join(cache, "spnego-proxy-lab", "verifier")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := "verify-" + hex.EncodeToString(sum[:8])
	bin := filepath.Join(dir, name)
	if st, err := os.Stat(bin); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
		return bin, nil
	}

	lock, err := os.OpenFile(filepath.Join(dir, "build.lock"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return "", err
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()
	if st, err := os.Stat(bin); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
		return bin, nil
	}

	src := filepath.Join(dir, name+".c")
	tmp := filepath.Join(dir, name+".tmp-"+fmt.Sprint(os.Getpid()))
	if err := os.WriteFile(src, source, 0o644); err != nil {
		return "", err
	}
	defer os.Remove(src)
	cmd := exec.Command("gcc", "-O2", "-Wall", "-o", tmp, src, "-lgssapi_krb5", "-lkrb5")
	out, err := cmd.CombinedOutput()
	if err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("gcc verify.c: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := os.Rename(tmp, bin); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return bin, nil
}

// Verify accepts b64 with the KDC's keytab and returns the client principal.
func Verify(krb5Conf, keytab, b64 string) (string, error) {
	bin, err := Build()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, b64)
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "KRB5_CONFIG", "KRB5_KTNAME", "KRB5CCNAME", "KRB5_KDC_PROFILE", "KRB5RCACHETYPE":
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"KRB5_CONFIG="+krb5Conf,
		"KRB5_KTNAME="+keytab,
		"KRB5RCACHETYPE=none",
	)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return "", fmt.Errorf("verify token: %w", err)
		}
		return "", fmt.Errorf("verify token: %w: %s", err, msg)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "OK ") {
			continue
		}
		for _, field := range strings.Fields(line) {
			if v, ok := strings.CutPrefix(field, "client="); ok {
				return v, nil
			}
		}
	}
	return "", errors.New("verify token: output has no client principal")
}
