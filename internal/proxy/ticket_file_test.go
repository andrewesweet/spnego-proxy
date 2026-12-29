//go:build linux || darwin

package proxy

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/messages"
)

func holdPasswordRead(t *testing.T, file string) *os.File {
	t.Helper()
	if err := syscall.Mkfifo(file, 0o600); err != nil {
		t.Fatal(err)
	}
	pipe, err := os.OpenFile(file, os.O_RDWR, 0) //nolint:gosec // private FIFO created above in the test directory
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pipe.Close() })
	return pipe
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

func TestOpenBreakerDoesNotWaitForBlockedFile(t *testing.T) {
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
}

// An open breaker says "wait", but waiting does not bring a password. The
// first row of BREAKER-13 comes first, unless a TGT is held.
func TestOpenBreakerNamesMissingPassword(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		held          bool
		status        int
	}{
		{"good", "password", false, 503}, {"gone", "", false, 500}, {"empty", "\n", false, 500}, {"gone beside a TGT", "", true, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := t.TempDir() + "/password"
			if tc.content != "" {
				file = writePasswordFile(t, tc.content, 0o600)
			}
			p := &Gokrb5TokenProvider{passwordFile: file}
			defer func() { _ = p.Close() }()
			p.guard.openUntil = time.Now().Add(time.Minute)
			if tc.held {
				p.tgt = &heldTicket{part: messages.EncKDCRepPart{EndTime: time.Now().Add(time.Hour)}}
			}
			_, err := p.grant(t.Context(), nil)
			if err == nil {
				t.Fatal("a token during the cooldown")
			}
			pe := tokenErrorToProxyError(err)
			if pe.statusCode != tc.status || pe.retryAt.IsZero() != (tc.status == 500) {
				t.Fatalf("status %d, retry at %v, want %d", pe.statusCode, pe.retryAt, tc.status)
			}
			if p.guard.failures != 0 || !p.guard.openUntil.After(time.Now()) {
				t.Fatal("the refusal changed the breaker")
			}
		})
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

func TestPasswordPipeStartupAndRecovery(t *testing.T) {
	file := t.TempDir() + "/pipe"
	if err := syscall.Mkfifo(file, 0o600); err != nil {
		t.Fatal(err)
	}
	writer := make(chan error, 1)
	go func() { writer <- os.WriteFile(file, []byte("start"), 0o600) }()
	if pass, err := getPassword(file); err != nil || string(pass) != "start" {
		t.Fatalf("startup failed: %v", err)
	}
	if err := <-writer; err != nil {
		t.Fatal(err)
	}
	p := &Gokrb5TokenProvider{passwordFile: file}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if pass, err := p.attemptPassword(ctx); len(pass) != 0 || !isTimeoutError(err) {
		t.Fatal("accepted a writerless pipe")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("updated"), 0o600); err != nil {
		t.Fatal(err)
	}
	again, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if pass, err := p.attemptPassword(again); string(pass) != "updated" || err != nil {
		t.Fatal("did not recover after file replacement")
	}
}

func TestPasswordPipeDiscardsIncompleteRead(t *testing.T) {
	file := t.TempDir() + "/pipe"
	pipe := holdPasswordRead(t, file)
	if _, err := pipe.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	p := &Gokrb5TokenProvider{passwordFile: file}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if pass, err := p.attemptPassword(ctx); len(pass) != 0 || !isTimeoutError(err) {
		t.Fatal("accepted incomplete password")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("updated"), 0o600); err != nil {
		t.Fatal(err)
	}
	again, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if pass, err := p.attemptPassword(again); string(pass) != "updated" || err != nil {
		t.Fatal("previous read blocked recovery")
	}
}

// A shell password helper closes the pipe between writes. Login needs
// one value for admission and another for the proof.
func TestPasswordPipeBetweenWrites(t *testing.T) {
	kdc, _ := startLockoutKDC(t, 0)
	password := kdc.Principals[testKDCUser].Password
	file := writePasswordFile(t, password, 0o600)
	p := newLockoutProvider(t, kdc, file)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(file, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := p.GetToken()
		done <- err
	}()
	timeout := time.After(3 * time.Second)
	writes := 0
	for {
		select {
		case err := <-done:
			if err != nil || writes != 2 {
				t.Fatalf("login after %d writes, want two: %v", writes, err)
			}
			return
		case <-timeout:
			t.Fatalf("login stalled after %d writes", writes)
		default:
		}
		// A non-blocking open lets the test stop if the reader gives up.
		f, err := os.OpenFile(file, os.O_WRONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // private test pipe
		if errors.Is(err, syscall.ENXIO) {
			time.Sleep(time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteString(password + "\n")
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		writes++
		time.Sleep(20 * time.Millisecond)
	}
}
func TestPasswordPauseWithoutTicket(t *testing.T) {
	for _, blocked := range []bool{true, false} {
		file := t.TempDir() + "/password"
		want := 503
		if blocked {
			holdPasswordRead(t, file)
			want = 500
		} else {
			file = writePasswordFile(t, "available", 0o600)
		}
		p := &Gokrb5TokenProvider{passwordFile: file}
		p.guard.limit, p.guard.proofs = 1, 1
		p.guard.clearProofs = time.Now().Add(time.Minute)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := p.grant(ctx, nil)
		cancel()
		_ = p.Close()
		if err == nil || errors.Is(err, context.DeadlineExceeded) || tokenErrorToProxyError(err).statusCode != want {
			t.Fatalf("blocked=%t, want prompt %d, got %v", blocked, want, err)
		}
	}
}

func (p *Gokrb5TokenProvider) waitForRead(t *testing.T) (running chan struct{}) {
	t.Helper()
	for end := time.Now().Add(rawIOTimeout); running == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("nobody reads the password")
		}
		p.mu.Lock()
		running = p.fileDone
		p.mu.Unlock()
	}
	return running
}

// answerPasswordRead waits in the kernel until the pipe has a reader.
func answerPasswordRead(t *testing.T, file, password string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(password), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNoWarningAfterAChangeDuringTheRead(t *testing.T) {
	for name, change := range map[string]func(p *Gokrb5TokenProvider){
		"close": func(p *Gokrb5TokenProvider) { _ = p.Close() },
		"login": func(p *Gokrb5TokenProvider) {
			p.mu.Lock()
			p.passwordRejected = false
			p.mu.Unlock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureSlog(t)
			file := t.TempDir() + "/password"
			if err := syscall.Mkfifo(file, 0o600); err != nil {
				t.Fatal(err)
			}
			p := &Gokrb5TokenProvider{passwordFile: file, passwordRejected: true}
			p.rejectedFingerprint = p.passwordFingerprint([]byte("rejected"))
			ticks, stop, ended := make(chan time.Time), make(chan struct{}), make(chan struct{})
			go func() {
				defer close(ended)
				p.repeatPasswordRejectionWarnings(&time.Ticker{C: ticks}, stop)
			}()
			ticks <- time.Now()
			p.waitForRead(t)
			change(p)
			answerPasswordRead(t, file, "rejected")
			close(stop)
			<-ended
			if got := logs.String(); got != "" {
				t.Errorf("logged %s", got)
			}
		})
	}
}

func TestOneReadOfThePasswordAtATime(t *testing.T) {
	file := t.TempDir() + "/password"
	if err := syscall.Mkfifo(file, 0o600); err != nil {
		t.Fatal(err)
	}
	p := &Gokrb5TokenProvider{passwordFile: file}
	first := make(chan string, 1)
	go func() {
		pass, _ := p.attemptPassword(t.Context())
		first <- string(pass)
	}()
	running := p.waitForRead(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := p.attemptPassword(ctx); !isTimeoutError(err) {
		t.Errorf("the second read gave %v", err)
	}
	if p.waitForRead(t) != running {
		t.Fatal("a second read began beside the first")
	}
	answerPasswordRead(t, file, "password")
	if pass := <-first; pass != "password" {
		t.Errorf("the first read gave %q", pass)
	}
}
