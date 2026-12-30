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

type slowTimer struct {
	context.Context
	deadline time.Time
}

func (c slowTimer) Deadline() (time.Time, bool) { return c.deadline, true }

func TestSlowPasswordFileInEitherOrder(t *testing.T) {
	slow, gone := t.TempDir()+"/password", t.TempDir()+"/password"
	holdPasswordRead(t, slow)
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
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
		if got := tokenErrorToProxyError(a.refusal).statusCode; a.password == passwordMissing || got != 503 {
			t.Errorf("spent=%v: status %d, password %d, want 503 and a password: %v", spent, got, a.password, a.refusal)
		}
	}
}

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
				time.Sleep(late + early)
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
