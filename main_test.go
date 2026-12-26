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
