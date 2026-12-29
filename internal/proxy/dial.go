package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

// NewTCPDialer gives the preferred address family a head start within the shared connection budget.
func NewTCPDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, FallbackDelay: fallbackDelay(timeout), KeepAlive: -1}
}

func fallbackDelay(limit time.Duration) time.Duration {
	const normal = 250 * time.Millisecond
	if limit == 0 {
		return normal
	}
	return max(10*time.Millisecond, min(normal, limit/4))
}

func setupDialer(ctx context.Context, d *net.Dialer) *net.Dialer {
	if deadline, ok := ctx.Deadline(); ok {
		if delay := fallbackDelay(time.Until(deadline)); delay < d.FallbackDelay {
			local := *d
			local.FallbackDelay = delay
			return &local
		}
	}
	return d
}

func extractHost(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// UpstreamTLSConfig holds optional TLS settings for the upstream proxy connection.
type UpstreamTLSConfig struct {
	Enabled            bool
	CAFile             string
	InsecureSkipVerify bool
	// TLSConfig is the pre-built TLS config populated by BuildTLSConfig.
	TLSConfig *tls.Config
	// Dialer is the pre-allocated net.Dialer.
	Dialer *net.Dialer
}

// BuildTLSConfig constructs a *tls.Config from UpstreamTLSConfig and stores it in TLSConfig.
func (c *UpstreamTLSConfig) BuildTLSConfig() error {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		caCert, err := os.ReadFile(c.CAFile)
		if err != nil {
			return fmt.Errorf("failed to read upstream CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caCert) {
			return fmt.Errorf("failed to parse upstream CA certificate from %s", c.CAFile)
		}
		tc.RootCAs = pool
	}
	if c.InsecureSkipVerify {
		tc.InsecureSkipVerify = true //nolint:gosec // user explicitly opted in via -upstream-tls-insecure
	}
	c.TLSConfig = tc
	return nil
}

func dialUpstream(addr string, tlsCfg UpstreamTLSConfig) (net.Conn, error) {
	return dialUpstreamContext(context.Background(), addr, tlsCfg)
}
func dialUpstreamContext(ctx context.Context, addr string, tlsCfg UpstreamTLSConfig) (net.Conn, error) {
	dialer := tlsCfg.Dialer
	if dialer == nil {
		dialer = NewTCPDialer(0)
	}
	dialer = holdFirstAck(setupDialer(ctx, dialer))
	if !tlsCfg.Enabled {
		return dialPlain(ctx, dialer, addr)
	}

	var tc *tls.Config
	if tlsCfg.TLSConfig != nil {
		tc = tlsCfg.TLSConfig.Clone()
	} else {
		tc = &tls.Config{MinVersion: tls.VersionTLS12} //nolint:gosec // tests without pre-built config
	}
	tc.ServerName = extractHost(addr)

	if dialer.Timeout != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dialer.Timeout)
		defer cancel()
	}
	if !dialer.Deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, dialer.Deadline)
		defer cancel()
	}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	transport := &tunnelConn{Conn: raw, tlsTransport: true}
	conn := wholeRecords(transport, tc)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("%w: %w", errHandshake, err)
	}
	return &upstreamTLSConn{Conn: conn, transport: transport}, nil
}

func dialPlain(ctx context.Context, dialer *net.Dialer, addr string) (net.Conn, error) {
	setup, ok := ctx.(*setupContext)
	if ok && dialer.Timeout > 0 && dialer.Deadline.IsZero() && net.ParseIP(extractHost(addr)) != nil {
		limit := time.Now().Add(dialer.Timeout)
		if deadline, ok := ctx.Deadline(); !ok || limit.Before(deadline) {
			ctx = limitedContext{setup, limit}
		}
		local := *dialer
		local.Timeout = 0
		dialer = &local
	}
	return dialer.DialContext(ctx, "tcp", addr)
}

type limitedContext struct {
	*setupContext
	limit time.Time
}

func (c limitedContext) Deadline() (time.Time, bool) { return c.limit, true }

var errHandshake = errors.New("upstream TLS handshake failed")

func tlsFailure(err error) *proxyError {
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var op *net.OpError
	switch {
	case errors.As(err, &cert):
		return errTLSCertificate
	case errors.As(err, &op) && op.Op == "remote error":
		return errTLSAlert
	case errors.Is(err, errHandshake), errors.As(err, &record), strings.HasPrefix(err.Error(), "tls:"), strings.HasPrefix(err.Error(), "local error: tls:"):
		return errTLSProtocol
	}
	return nil
}

func dialError(err error, target string) *proxyError {
	var dns *net.DNSError
	lookup := errors.As(err, &dns)
	if isTimeoutError(err) || errors.Is(err, context.DeadlineExceeded) {
		// A deadline can expire before the resolver constructs a DNSError.
		var op *net.OpError
		if lookup || errors.As(err, &op) && op.Addr == nil && net.ParseIP(extractHost(target)) == nil && !errors.Is(err, errHandshake) {
			return errDNSTimeout
		}
		return errConnectionTimeout
	}
	if lookup {
		return errDNS
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return errNoRoute
	}
	if pe := tlsFailure(err); pe != nil {
		return pe
	}
	return errConnectionRefused
}
