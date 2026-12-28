//go:build linux || darwin

package proxy

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// slowTimer is a context whose deadline has come but whose own timer never
// fires. It forces the order in which a dial sees the deadline first.
type slowTimer struct {
	context.Context
	deadline time.Time
}

func (c slowTimer) Deadline() (time.Time, bool) { return c.deadline, true }

// TestPasswordInTimeIsNotMissing checks that an attempt which ends right after
// it got its password does not blame the password, also with no login try left.
func TestPasswordInTimeIsNotMissing(t *testing.T) {
	kdc, _ := startLockoutKDC(t, 0)
	for _, spent := range []bool{false, true} {
		p := newLockoutProvider(t, kdc, writePasswordFile(t, "password", 0o600))
		p.passwordFile = ""
		p.stdinPassword = []byte("password")
		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		a := &ticketAttempt{done: make(chan struct{}), cancel: cancel, spent: spent}
		p.flight = a
		p.acquire(ctx, a)
		if a.refusal == nil {
			t.Fatal("no refusal")
		}
		if got := tokenErrorToProxyError(a.refusal).statusCode; a.missing || got != 503 {
			t.Errorf("spent=%v: status %d, missing %v, want 503 and a password: %v", spent, got, a.missing, a.refusal)
		}
	}
}

// TestSetupLimitNamedWhenTheDialIsFirst checks that a dial which ends at the
// limit for the tunnel setup names that limit, even if the dial sees it first.
func TestSetupLimitNamedWhenTheDialIsFirst(t *testing.T) {
	cfg := defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "test-token"})
	cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
	cfg.TunnelSetupTimeout = time.Minute
	cfg.force = slowTimer{t.Context(), time.Now().Add(-time.Second)}
	client, conn := net.Pipe()
	defer func() { _ = client.Close() }()
	go handleClient(conn, cfg)
	_ = client.SetDeadline(time.Now().Add(rawIOTimeout))
	if _, err := io.WriteString(client, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	answer, _ := io.ReadAll(client)
	if !strings.HasPrefix(string(answer), "HTTP/1.1 504 ") || !strings.Contains(string(answer), "-tunnel-setup-timeout") {
		t.Errorf("answer %q", answer)
	}
}
