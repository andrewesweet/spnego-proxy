package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/internal/proxy"
)

// closingProvider is an authentication source that counts its Close calls.
type closingProvider struct {
	closes   int
	closeErr error
}

func (p *closingProvider) GetToken() (string, error) { return "", errors.New("not used") }

func (p *closingProvider) Close() error {
	p.closes++
	return p.closeErr
}

// staticListener exposes a fixed net.Addr for listener classification tests.
type staticListener struct {
	addr net.Addr
}

func (l staticListener) Accept() (net.Conn, error) { return nil, errors.New("not implemented") }
func (l staticListener) Close() error              { return nil }
func (l staticListener) Addr() net.Addr            { return l.addr }

// TestListenerNeedsRestrictionWarning pins HTTP-11 address classification:
// loopback listeners never warn, wildcard and other non-loopback bound
// addresses warn unless an allowlist is configured.
func TestListenerNeedsRestrictionWarning(t *testing.T) {
	allowed := []*net.IPNet{{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(32, 32)}}
	tests := []struct {
		name    string
		ip      net.IP
		allowed []*net.IPNet
		want    bool
	}{
		{"ipv4 loopback", net.ParseIP("127.0.0.1"), nil, false},
		{"ipv4 loopback other", net.ParseIP("127.0.0.2"), nil, false},
		{"ipv6 loopback", net.ParseIP("::1"), nil, false},
		{"ipv4 wildcard", net.ParseIP("0.0.0.0"), nil, true},
		{"ipv6 wildcard", net.ParseIP("::"), nil, true},
		{"non-loopback", net.ParseIP("192.0.2.10"), nil, true},
		{"wildcard with allowlist", net.ParseIP("0.0.0.0"), allowed, false},
		{"loopback with allowlist", net.ParseIP("127.0.0.1"), allowed, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := staticListener{addr: &net.TCPAddr{IP: tt.ip, Port: 8080}}
			if got := listenerNeedsRestrictionWarning(l, tt.allowed); got != tt.want {
				t.Errorf("listenerNeedsRestrictionWarning(%v, %v) = %v, want %v", tt.ip, tt.allowed, got, tt.want)
			}
		})
	}
}

// TestWarnUnrestrictedListenerLogsOnce pins that an unrestricted non-loopback
// listener emits exactly one JSON WARN line mentioning -allowed-ips, and that
// loopback or an explicit allowlist emits none.
func TestWarnUnrestrictedListenerLogsOnce(t *testing.T) {
	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	allowed := []*net.IPNet{{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(32, 32)}}
	warnUnrestrictedListener(staticListener{addr: &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 8080}}, nil)
	warnUnrestrictedListener(staticListener{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}}, nil)
	warnUnrestrictedListener(staticListener{addr: &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 8080}}, allowed)

	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("warning lines = %d, want 1; log:\n%s", len(lines), log.String())
	}
	if !strings.Contains(lines[0], `"level":"WARN"`) || !strings.Contains(lines[0], "-allowed-ips") {
		t.Errorf("warning line = %s, want WARN mentioning -allowed-ips", lines[0])
	}
}

// TestShutdownClosesProvider checks that shutdown closes the authentication
// source once through the circuit breaker and logs an error of that call.
func TestShutdownClosesProvider(t *testing.T) {
	for name, closeErr := range map[string]error{"closed": nil, "close fails": errors.New("credential cache is gone")} {
		t.Run(name, func(t *testing.T) {
			var log bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })

			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			source := &closingProvider{closeErr: closeErr}
			cfg := proxy.Config{Provider: proxy.NewCircuitBreakerTokenProvider(source, 1, time.Second), Pseudonym: "test"}
			ctx, shutdown := context.WithCancel(t.Context())
			shutdown()
			serve(ctx, l, cfg, time.Second)

			if source.closes != 1 {
				t.Errorf("the source was closed %d times, want once", source.closes)
			}
			if closeErr == nil {
				if strings.Contains(log.String(), "failed to close") {
					t.Errorf("log = %s, want no close error", log.String())
				}
			} else if !strings.Contains(log.String(), "failed to close token provider") || !strings.Contains(log.String(), closeErr.Error()) {
				t.Errorf("log = %s, want the close error", log.String())
			}
		})
	}
}
