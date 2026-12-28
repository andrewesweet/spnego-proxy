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
// it got its password does not blame the password.
func TestPasswordInTimeIsNotMissing(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	p := &Gokrb5TokenProvider{stdinPassword: []byte("password")}
	defer func() { _ = p.Close() }()
	p.guard.threshold = 5
	a := &ticketAttempt{}
	err := p.admit(ctx, a)
	if err == nil || a.missing || tokenErrorToProxyError(err).statusCode != 503 {
		t.Fatalf("want 503 and a password, got %v, missing = %v", err, a.missing)
	}
}

// TestDialTimeoutNamesTheEarlierLimit checks that a dial which ends at the limit
// for the tunnel setup names that limit, even if the dial sees it first. If both
// have passed when somebody looks, the earlier one is the reason.
func TestDialTimeoutNamesTheEarlierLimit(t *testing.T) {
	t.Run("setup", func(t *testing.T) { testDialTimeoutHint(t, 5*time.Second, true) })
	t.Run("dial", func(t *testing.T) { testDialTimeoutHint(t, -time.Minute, false) })

	start := time.Now().Add(-time.Minute)
	for _, tc := range []struct {
		setup time.Time
		dial  time.Duration
		want  bool
	}{
		{start.Add(10 * time.Second), 10*time.Second + 1, true},
		{start.Add(10*time.Second + 1), 10 * time.Second, false},
		{start.Add(10 * time.Second), 0, true},
		{start.Add(time.Hour), 10 * time.Second, false},
		{start.Add(time.Hour), 0, false}, // the system's own limit
	} {
		if got := setupEndedDial(slowTimer{t.Context(), tc.setup}, start, tc.dial); got != tc.want {
			t.Errorf("setup until %v, dial for %v: the setup ended it = %t", tc.setup.Sub(start), tc.dial, got)
		}
	}
}

func testDialTimeoutHint(t *testing.T, dialLimit time.Duration, wantSetup bool) {
	cfg := defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "test-token"})
	cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
	cfg.DialTimeout = dialLimit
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
	if !strings.HasPrefix(string(answer), "HTTP/1.1 504 ") || strings.Contains(string(answer), "-tunnel-setup-timeout") != wantSetup {
		t.Errorf("answer %q", answer)
	}
}
