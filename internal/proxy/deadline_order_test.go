//go:build linux || darwin

package proxy

import (
	"context"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

// slowTimer is a context whose deadline comes but whose own timer never fires.
// It forces the order in which others that watch the deadline are first. A
// context derived from it with a later deadline behaves the same way.
type slowTimer struct {
	context.Context
	deadline time.Time
}

func (c slowTimer) Deadline() (time.Time, bool) { return c.deadline, true }

// TestSlowPasswordFileInEitherOrder checks that an open breaker says "wait"
// about a file that gives no answer, whichever clock shows the limit first, and
// "act" about a file that is gone.
func TestSlowPasswordFileInEitherOrder(t *testing.T) {
	slow, gone := t.TempDir()+"/password", t.TempDir()+"/password"
	holdPasswordRead(t, slow)
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	// No timer runs below late, because its deadline is the earliest.
	late := slowTimer{t.Context(), time.Now().Add(-time.Second)}
	for _, tc := range []struct {
		name, file string
		ctx        context.Context
		status     int
	}{
		{"the read is first", slow, late, 503},
		{"the context is first", slow, expired, 503},
		{"no file", gone, late, 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Gokrb5TokenProvider{passwordFile: tc.file}
			defer func() { _ = p.Close() }()
			p.guard.openUntil = time.Now().Add(time.Minute)
			err := p.admit(tc.ctx, &ticketAttempt{})
			if err == nil || tokenErrorToProxyError(err).statusCode != tc.status {
				t.Fatalf("want %d, got %v", tc.status, err)
			}
		})
	}
}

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

// TestSetupLimitNamedOnlyIfItEndsFirst checks that the 504 advises raising the
// setup limit only if that one ended the dial, even if both have passed before
// the dial returns.
func TestSetupLimitNamedOnlyIfItEndsFirst(t *testing.T) {
	const early, late = 50 * time.Millisecond, time.Second
	for _, tc := range []struct {
		name        string
		dial, setup time.Duration
		namesSetup  bool
	}{
		{"dial limit first", early, late, false},
		{"setup limit first", late, early, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := startRawTCPServer(t, func(net.Conn) {})
			cfg := defaultTestConfig(srv.Addr(), &stubTokenProvider{token: "test-token"})
			cfg.DialTimeout, cfg.TunnelSetupTimeout = tc.dial, tc.setup
			cfg.UpstreamTLS.Dialer = NewTCPDialer(tc.dial)
			cfg.UpstreamTLS.Dialer.Control = func(string, string, syscall.RawConn) error {
				time.Sleep(late + early) // both limits pass here
				return nil
			}
			addr, _, _ := startServeForTest(t, cfg, time.Second)
			client := dialRawClient(t, addr)
			if _, err := io.WriteString(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			answer, _ := io.ReadAll(client)
			if !strings.HasPrefix(string(answer), "HTTP/1.1 504 ") || !strings.Contains(string(answer), "error="+errorTypeConnectionTimeout) {
				t.Fatalf("answer %q", answer)
			}
			if got := strings.Contains(string(answer), "-tunnel-setup-timeout"); got != tc.namesSetup {
				t.Errorf("names the setup limit: %t, want %t: %q", got, tc.namesSetup, answer)
			}
		})
	}
}
