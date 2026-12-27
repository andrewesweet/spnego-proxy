//go:build linux || darwin

package proxy

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"
)

func holdPasswordRead(t *testing.T, file string) {
	t.Helper()
	if err := syscall.Mkfifo(file, 0o600); err != nil {
		t.Fatal(err)
	}
	pipe, err := os.OpenFile(file, os.O_RDWR, 0) //nolint:gosec // private FIFO created above in the test directory
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pipe.Close() })
}

// Hold a file read in the kernel, not the KDC. A refresh must leave the
// held service usable and shutdown must not need the writer to finish.
func TestBlockedPasswordRefresh(t *testing.T) {
	kdc, _ := startLockoutKDC(t, 0)
	file := writePasswordFile(t, kdc.Principals[testKDCUser].Password, 0o600)
	p := newLockoutProvider(t, kdc, file)
	if _, err := p.GetToken(); err != nil {
		t.Fatal(err)
	}
	p.tgt.doubt = true
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	holdPasswordRead(t, file)
	started := make(chan struct{})
	go func() {
		p.rejected(tokenGrant{generation: 1})
		close(started)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("refresh blocked admission")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		g, err := p.grant(ctx, nil)
		if err == nil && (g.waited || g.token == "") {
			t.Error("did not use held ticket")
		}
		_ = p.Close()
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("password read blocked held ticket or shutdown")
	}
}

func TestPasswordReadSharesAttemptDeadline(t *testing.T) {
	file := t.TempDir() + "/password"
	holdPasswordRead(t, file)
	p := &Gokrb5TokenProvider{passwordFile: file}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	a := &ticketAttempt{done: make(chan struct{}), cancel: cancel}
	p.flight = a
	go p.acquire(ctx, a)
	select {
	case <-a.done:
		if !a.missing || a.refusal == nil || p.guard.failures != 0 || p.guard.proofs != 0 {
			t.Fatal("blocked read was not settled as a local failure")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read outlived attempt deadline")
	}
}

func TestOpenBreakerSkipsBlockedFile(t *testing.T) {
	file := t.TempDir() + "/password"
	holdPasswordRead(t, file)
	p := &Gokrb5TokenProvider{passwordFile: file}
	p.guard.openUntil = time.Now().Add(time.Minute)
	defer func() { _ = p.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := p.grant(ctx, nil)
	if ctx.Err() != nil || err == nil || tokenErrorToProxyError(err).statusCode != 503 {
		t.Fatalf("open breaker should return a prompt 503, got %v", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fileDone != nil {
		t.Fatal("opened the password file during cooldown")
	}
}

func TestDueTGTOutlivesBlockedFile(t *testing.T) {
	kdc, as := startLockoutKDC(t, 0)
	file := writePasswordFile(t, kdc.Principals[testKDCUser].Password, 0o600)
	p := newLockoutProvider(t, kdc, file)
	if _, err := p.GetToken(); err != nil {
		t.Fatal(err)
	}
	before := as.count()
	p.service = nil
	p.tgt.part.AuthTime = time.Now().Add(-time.Hour)
	p.tgt.part.EndTime = time.Now().Add(time.Minute)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	holdPasswordRead(t, file)
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	start := time.Now()
	got, err := p.grant(ctx, nil)
	if err != nil || got.token == "" || as.count() != before || time.Since(start) < 4*time.Second {
		t.Fatalf("held TGT after %s, AS count %d, want %d, err %v", time.Since(start), as.count(), before, err)
	}
}
