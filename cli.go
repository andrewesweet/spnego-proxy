package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/andrewesweet/spnego-proxy/internal/proxy"
)

// cliConfig holds every CLI flag value, decoupled from flag parsing so the
// parse/validation/wiring logic can be exercised without spawning a process.
type cliConfig struct {
	Addr  string
	Proxy string
	SPN   string
	Debug bool

	DialTimeout        time.Duration
	ReadTimeout        time.Duration
	DrainTimeout       time.Duration
	KeepAlive          time.Duration
	IdleTimeout        time.Duration
	ResponseTimeout    time.Duration
	TunnelSetupTimeout time.Duration
	MaxConns           int
	ConnectPorts       string
	AllowedIPs         string
	NoProxy            string
	CBThreshold        int64
	CBTimeout          time.Duration

	Forwarded     bool
	XForwardedFor bool

	UpstreamTLS         bool
	UpstreamCA          string
	UpstreamTLSInsecure bool

	CfgFile       string
	User          string
	Realm         string
	PasswordFile  string
	PasswordTries int64
	PasswordPause time.Duration
	ShowVersion   bool
}

// parseFlags defines the CLI flags, parses args, and returns the populated
// cliConfig together with the FlagSet (so callers can render usage). It uses
// flag.ContinueOnError so parse failures are returned rather than calling
// os.Exit; main() maps the error to the historical exit codes.
func parseFlags(args []string) (*cliConfig, *flag.FlagSet, error) {
	c := &cliConfig{}
	fs := flag.NewFlagSet("spnego-proxy", flag.ContinueOnError)

	fs.StringVar(&c.Addr, "addr", "127.0.0.1:8080", "bind address")
	fs.StringVar(&c.Proxy, "proxy", "", "proxy address")
	fs.StringVar(&c.SPN, "spn", "", "service principal name; accepts service@host or service/host (default: derived from -proxy)")
	fs.BoolVar(&c.Debug, "debug", false, "turn on debugging")

	fs.DurationVar(&c.DialTimeout, "dial-timeout", 30*time.Second, "time for DNS, TCP and TLS to the upstream proxy or a direct target (0 to disable)")
	fs.DurationVar(&c.ReadTimeout, "read-timeout", 30*time.Second, "time to receive the client request head (0 to disable)")
	fs.DurationVar(&c.DrainTimeout, "drain-timeout", 30*time.Second, "time to drain connections on shutdown (0 to stop immediately)")
	fs.DurationVar(&c.KeepAlive, "keepalive", 30*time.Second, "TCP keepalive period for idle connection detection (0 to disable)")
	fs.DurationVar(&c.IdleTimeout, "idle-timeout", 5*time.Minute,
		"idle timeout for CONNECT tunnels; connections with no data flow are closed after this duration (0 to disable)")
	fs.DurationVar(&c.ResponseTimeout, "response-timeout", 5*time.Minute,
		"timeout for the next bytes of a response from the upstream proxy or a -noproxy target (0 to disable)")
	fs.DurationVar(&c.TunnelSetupTimeout, "tunnel-setup-timeout", 10*time.Minute,
		"timeout for setting up a CONNECT tunnel from admission to its outcome (0 to disable)")
	fs.IntVar(&c.MaxConns, "max-conns", 512, "concurrent client limit (503 when full, 0 for unlimited)")
	fs.StringVar(&c.ConnectPorts, "connect-ports", "443", "comma-separated list of ports allowed for CONNECT tunneling (default: 443; use "+proxy.ConnectPortWildcard+" for all)")
	fs.StringVar(&c.AllowedIPs, "allowed-ips", "",
		"comma-separated list of allowed client IPs or CIDR ranges (empty = allow all; recommended when binding to non-loopback)")
	fs.StringVar(&c.NoProxy, "noproxy", "",
		"comma-separated list of hosts/domains/IPs/CIDRs to bypass upstream proxy (supports *.domain, .domain, CIDR, * for all; also reads NO_PROXY/no_proxy env vars)")
	fs.Int64Var(&c.CBThreshold, "cb-threshold", int64(proxy.CBConsecutiveFailures),
		"consecutive failures before circuit breaker opens (token acquisitions are serialised, so a burst of requests cannot exceed this count)")
	fs.DurationVar(&c.CBTimeout, "cb-timeout", proxy.CBTimeout,
		"circuit breaker cooldown duration")

	fs.BoolVar(&c.Forwarded, "forwarded", false, "inject RFC 7239 Forwarded header with obfuscated client identifier")
	fs.BoolVar(&c.XForwardedFor, "x-forwarded-for", false, "append X-Forwarded-For and replace X-Forwarded-Proto and X-Forwarded-Host")

	fs.BoolVar(&c.UpstreamTLS, "upstream-tls", false,
		"use TLS for upstream proxy connection")
	fs.StringVar(&c.UpstreamCA, "upstream-ca", "",
		"path to CA certificate for upstream TLS verification")
	fs.BoolVar(&c.UpstreamTLSInsecure, "upstream-tls-insecure", false,
		"skip TLS certificate verification for upstream (not recommended)")

	// Flags for gokrb5 password-based auth (optional on macOS, required on other platforms)
	fs.StringVar(&c.CfgFile, "config", "", "kerberos config file")
	fs.StringVar(&c.User, "user", "", "kerberos user name")
	fs.StringVar(&c.Realm, "realm", "", "kerberos realm")
	fs.StringVar(&c.PasswordFile, "password-file", "", "password file path (4096 bytes maximum, re-read for each login; logins stop after a KDC password rejection until the password value changes; trailing CR/LF ignored)")
	fs.Int64Var(&c.PasswordTries, "password-tries", 4,
		"password proofs the KDC did not accept before the pause (0 to 4294967295; 0 disables the limit)")
	fs.DurationVar(&c.PasswordPause, "password-pause", 17*time.Minute,
		"wait after -password-tries proofs that the KDC did not accept (must be greater than 0)")
	fs.BoolVar(&c.ShowVersion, "version", false, "print version information and exit")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "%s\n\n", versionString())
		fmt.Fprintf(os.Stderr, "Usage of %s:\n", "spnego-proxy")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return nil, fs, err
	}
	return c, fs, nil
}

// cbThresholdMax is the largest value -cb-threshold accepts: the threshold is
// stored as a uint32 by the circuit breaker, so a larger value would wrap.
// passwordTriesMax is the largest value -password-tries accepts: the proof
// count is stored as a uint32, so a larger value would wrap.
const (
	cbThresholdMax   = 1<<32 - 1
	passwordTriesMax = 1<<32 - 1
)

// validateFlags rejects flag values that would silently change the behaviour of
// the component they configure. The circuit breaker needs a positive threshold
// (the breaker opens on the first failure when it is 0 because
// ConsecutiveFailures >= 0 always holds) and a positive timeout (gobreaker
// replaces a Timeout of zero or less with its 60s default). Validation also
// rejects an empty CONNECT port list (HTTP-2), negative durations (HTTP-10),
// and out-of-range password proof limits (BREAKER-15); zero keeps each flag's
// documented meaning.
func validateFlags(c *cliConfig) error {
	if c.CBThreshold <= 0 || c.CBThreshold > cbThresholdMax {
		return fmt.Errorf("-cb-threshold must be between 1 and %d, got %d", cbThresholdMax, c.CBThreshold)
	}
	if c.CBTimeout <= 0 {
		return fmt.Errorf("-cb-timeout must be greater than 0, got %v", c.CBTimeout)
	}
	if c.PasswordTries < 0 || c.PasswordTries > passwordTriesMax {
		return fmt.Errorf("-password-tries must be between 0 and %d, got %d", passwordTriesMax, c.PasswordTries)
	}
	if c.PasswordPause <= 0 {
		return fmt.Errorf("-password-pause must be greater than 0, got %v", c.PasswordPause)
	}
	if len(proxy.SplitCSV(c.ConnectPorts)) == 0 {
		return fmt.Errorf("-connect-ports must contain at least one port (use %s for all ports)", proxy.ConnectPortWildcard)
	}
	for _, d := range []struct {
		name  string
		value time.Duration
	}{
		{"dial-timeout", c.DialTimeout},
		{"read-timeout", c.ReadTimeout},
		{"drain-timeout", c.DrainTimeout},
		{"keepalive", c.KeepAlive},
		{"idle-timeout", c.IdleTimeout},
		{"response-timeout", c.ResponseTimeout},
		{"tunnel-setup-timeout", c.TunnelSetupTimeout},
	} {
		if d.value < 0 {
			return fmt.Errorf("-%s must not be negative, got %v", d.name, d.value)
		}
	}
	return nil
}

// buildProvider selects and constructs the token provider from the CLI
// config: gokrb5 password-based auth when -user is set, otherwise the
// platform-native GSS-API provider. The result is wrapped in the circuit
// breaker.
func buildProvider(c *cliConfig) (proxy.TokenProvider, error) {
	var provider proxy.TokenProvider
	var err error

	if c.User != "" {
		var password *proxy.Gokrb5TokenProvider
		password, err = proxy.NewGokrb5TokenProvider(c.User, c.Realm, c.CfgFile, c.PasswordFile, c.Proxy, c.SPN, c.Debug)
		if err == nil {
			password.SetPasswordLimits(uint32(c.PasswordTries), c.PasswordPause) //nolint:gosec // validated in validateFlags
			provider = password
		}
	} else {
		// Try platform-native GSS-API (macOS) or error on other platforms
		provider, err = proxy.NewNativeTokenProvider(c.Proxy, c.SPN)
	}
	if err != nil {
		return nil, err
	}
	return proxy.NewCircuitBreakerTokenProvider(provider, uint32(c.CBThreshold), c.CBTimeout), nil //nolint:gosec // validateFlags bounds the threshold to uint32
}

// buildConfig assembles the proxy.Config that Serve runs with from the parsed
// CLI flags, the token provider, and the generated Via pseudonym. Every
// failure here is a startup misconfiguration, so it is logged and exits 1
// exactly as it did when this wiring was inline in main.
func buildConfig(c *cliConfig, provider proxy.TokenProvider, pseudonym string) proxy.Config {
	allowList, err := proxy.ParseAllowList(c.AllowedIPs)
	if err != nil {
		slog.Error("invalid -allowed-ips", "error", err)
		os.Exit(1)
	}

	noProxyPatterns := proxy.ResolveNoProxy(c.NoProxy)
	var noProxy *proxy.NoProxyMatcher
	if noProxyPatterns != "" {
		noProxy = proxy.NewNoProxyMatcher(noProxyPatterns)
		source := "flag"
		if c.NoProxy == "" {
			source = "env"
		}
		slog.Info("noproxy bypass configured", "patterns", noProxyPatterns, "source", source)
	}

	// Build the upstream TLS config once at startup (avoids re-reading CA file per connection).
	upstreamTLSCfg := proxy.UpstreamTLSConfig{
		Enabled:            c.UpstreamTLS,
		CAFile:             c.UpstreamCA,
		InsecureSkipVerify: c.UpstreamTLSInsecure,
		Dialer:             proxy.NewTCPDialer(c.DialTimeout),
	}
	if err := upstreamTLSCfg.BuildTLSConfig(); err != nil {
		slog.Error("failed to build upstream TLS config", "error", err)
		os.Exit(1)
	}
	if c.UpstreamTLSInsecure {
		slog.Warn("upstream TLS certificate verification is disabled")
	}

	return proxy.Config{
		Upstream:           c.Proxy,
		Provider:           provider,
		Pseudonym:          pseudonym,
		DialTimeout:        c.DialTimeout,
		ReadTimeout:        c.ReadTimeout,
		KeepAlive:          c.KeepAlive,
		IdleTimeout:        c.IdleTimeout,
		ResponseTimeout:    c.ResponseTimeout,
		TunnelSetupTimeout: c.TunnelSetupTimeout,
		MaxConns:           c.MaxConns,
		ConnectPorts:       proxy.SplitCSV(c.ConnectPorts),
		AllowedIPs:         allowList,
		NoProxy:            noProxy,
		Forwarding: proxy.ForwardingConfig{
			ForwardedEnabled:     c.Forwarded,
			XForwardedForEnabled: c.XForwardedFor,
		},
		UpstreamTLS: upstreamTLSCfg,
	}
}
