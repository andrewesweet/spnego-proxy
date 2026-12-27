package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"time"
)

// NewTCPDialer gives the preferred address family a head start within
// the shared connection budget. Go starts its timer after DNS.
func NewTCPDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, FallbackDelay: fallbackDelay(timeout)}
}

func fallbackDelay(limit time.Duration) time.Duration {
	const normal = 250 * time.Millisecond
	if limit == 0 {
		return normal
	}
	return max(10*time.Millisecond, min(normal, limit/4))
}

// extractHost returns the host portion of addr, stripping any port suffix.
// If addr has no port, it is returned unchanged.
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
	// TLSConfig is the pre-built *tls.Config constructed once at startup.
	// dialUpstream clones it and sets ServerName per connection.
	// Call buildTLSConfig to populate it from the other fields.
	TLSConfig *tls.Config
	// Dialer is the pre-allocated net.Dialer constructed once at startup.
	Dialer *net.Dialer
}

// BuildTLSConfig constructs a *tls.Config from the fields of UpstreamTLSConfig
// and stores it in TLSConfig. It is called once at startup (and in tests) so
// that dialUpstream can clone the result without re-reading the CA file per connection.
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

// dialUpstream connects to the upstream proxy, optionally using TLS.
// tlsCfg.Dialer must be non-nil; it is pre-allocated at startup by main().
func dialUpstream(addr string, tlsCfg UpstreamTLSConfig) (net.Conn, error) {
	dialer := tlsCfg.Dialer
	if dialer == nil {
		dialer = NewTCPDialer(0)
	}
	if !tlsCfg.Enabled {
		return dialer.Dial("tcp", addr)
	}

	var tc *tls.Config
	if tlsCfg.TLSConfig != nil {
		tc = tlsCfg.TLSConfig.Clone()
	} else {
		tc = &tls.Config{MinVersion: tls.VersionTLS12} //nolint:gosec // fallback for tests without pre-built config
	}
	tc.ServerName = extractHost(addr)

	ctx := context.Background()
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
	transport := &tunnelConn{Conn: raw}
	conn := tls.Client(transport, tc)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &upstreamTLSConn{Conn: conn, transport: transport}, nil
}
