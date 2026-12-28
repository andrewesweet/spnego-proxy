package main

import (
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/internal/proxy"
)

// minimalKrb5Conf is a minimal krb5.conf sufficient for config.Load to succeed
// and client.NewWithPassword to construct a client without hitting the network.
const minimalKrb5Conf = `[libdefaults]
  default_realm = TEST.REALM
[realms]
  TEST.REALM = {
    kdc = 127.0.0.1
  }
`

// writeFile writes content to a temp file, then chmods it to perm. The file
// is always created at 0600 and the exact mode applied via os.Chmod (a literal
// perm arg to os.WriteFile/os.Chmod trips gosec G306/G302; a variable does
// not — same pattern as internal/proxy's writePasswordFile helper).
func writeFile(t *testing.T, name, content string, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatalf("chmod %s: %v", name, err)
	}
	return path
}

// TestParseFlagsDefaults pins the default flag values. These defaults are part
// of the SemVer CLI contract surface (see CLAUDE.md § Versioning): changing any
// of them is a breaking change, so this test must fail loudly if one drifts.
func TestParseFlagsDefaults(t *testing.T) {
	c, fs, err := parseFlags(nil)
	if err != nil {
		t.Fatalf("parseFlags(nil) error: %v", err)
	}
	if fs == nil {
		t.Fatal("parseFlags returned nil FlagSet")
	}

	checks := []struct {
		name string
		got  any
		want any
	}{
		{"addr", c.Addr, "127.0.0.1:8080"},
		{"proxy", c.Proxy, ""},
		{"spn", c.SPN, ""},
		{"debug", c.Debug, false},
		{"dial-timeout", c.DialTimeout, 30 * time.Second},
		{"read-timeout", c.ReadTimeout, 30 * time.Second},
		{"drain-timeout", c.DrainTimeout, 30 * time.Second},
		{"keepalive", c.KeepAlive, 30 * time.Second},
		{"idle-timeout", c.IdleTimeout, 5 * time.Minute},
		{"response-timeout", c.ResponseTimeout, 5 * time.Minute},
		{"tunnel-setup-timeout", c.TunnelSetupTimeout, 10 * time.Minute},
		{"max-conns", c.MaxConns, 512},
		{"connect-ports", c.ConnectPorts, "443"},
		{"allowed-ips", c.AllowedIPs, ""},
		{"noproxy", c.NoProxy, ""},
		{"cb-threshold", c.CBThreshold, int64(proxy.CBConsecutiveFailures)},
		{"cb-timeout", c.CBTimeout, proxy.CBTimeout},
		{"forwarded", c.Forwarded, false},
		{"x-forwarded-for", c.XForwardedFor, false},
		{"upstream-tls", c.UpstreamTLS, false},
		{"upstream-ca", c.UpstreamCA, ""},
		{"upstream-tls-insecure", c.UpstreamTLSInsecure, false},
		{"password-tries", c.PasswordTries, int64(4)},
		{"password-pause", c.PasswordPause, 17 * time.Minute},
		{"version", c.ShowVersion, false},
	}
	for _, ch := range checks {
		if ch.got != ch.want {
			t.Errorf("default %s = %v, want %v (CLI contract change?)", ch.name, ch.got, ch.want)
		}
	}
}

func TestParseFlagsOverrides(t *testing.T) {
	c, _, err := parseFlags([]string{
		"-addr", ":9999",
		"-proxy", "proxy.example:3128",
		"-dial-timeout", "5s",
		"-connect-ports", "443,8443",
		"-cb-threshold", "7",
		"-forwarded",
		"-password-tries", "7",
		"-password-pause", "5s",
		"-tunnel-setup-timeout", "2m",
	})
	if err != nil {
		t.Fatalf("parseFlags error: %v", err)
	}
	if c.Addr != ":9999" || c.Proxy != "proxy.example:3128" {
		t.Errorf("addr/proxy not applied: %q %q", c.Addr, c.Proxy)
	}
	if c.DialTimeout != 5*time.Second {
		t.Errorf("dial-timeout = %v, want 5s", c.DialTimeout)
	}
	if c.ConnectPorts != "443,8443" {
		t.Errorf("connect-ports = %q", c.ConnectPorts)
	}
	if c.CBThreshold != 7 {
		t.Errorf("cb-threshold = %d, want 7", c.CBThreshold)
	}
	if !c.Forwarded {
		t.Error("forwarded not set")
	}
	if c.PasswordTries != 7 {
		t.Errorf("password-tries = %d, want 7", c.PasswordTries)
	}
	if c.PasswordPause != 5*time.Second {
		t.Errorf("password-pause = %v, want 5s", c.PasswordPause)
	}
	if c.TunnelSetupTimeout != 2*time.Minute {
		t.Errorf("tunnel-setup-timeout = %v, want 2m", c.TunnelSetupTimeout)
	}
}

func TestParseFlagsUnknownFlag(t *testing.T) {
	_, fs, err := parseFlags([]string{"-no-such-flag"})
	if err == nil {
		t.Fatal("expected error for unknown flag, got nil")
	}
	if fs == nil {
		t.Error("FlagSet must be returned even on parse error (main renders usage)")
	}
}

// TestParseFlagsHelp pins the contract main.go relies on: -h yields
// flag.ErrHelp, which main maps to exit code 0 (vs exit 2 for other errors).
func TestParseFlagsHelp(t *testing.T) {
	_, _, err := parseFlags([]string{"-h"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("parseFlags(-h) = %v, want flag.ErrHelp", err)
	}
}

func TestParseFlagsVersion(t *testing.T) {
	c, _, err := parseFlags([]string{"-version"})
	if err != nil {
		t.Fatalf("parseFlags(-version) error: %v", err)
	}
	if !c.ShowVersion {
		t.Error("ShowVersion not set by -version")
	}
}

// TestBuildProviderGokrb5MissingConfigRealm covers the gokrb5 fast-fail branch:
// -user set but -config/-realm absent.
func TestBuildProviderGokrb5MissingConfigRealm(t *testing.T) {
	p, err := buildProvider(&cliConfig{User: "alice"})
	if err == nil {
		t.Fatal("expected error when -config/-realm missing, got nil")
	}
	if p != nil {
		t.Error("provider must be nil on error")
	}
	if !strings.Contains(err.Error(), "-config and -realm are required") {
		t.Errorf("error = %v, want mention of required -config/-realm", err)
	}
}

func TestBuildProviderGokrb5BadPasswordFile(t *testing.T) {
	cfg := writeFile(t, "krb5.conf", minimalKrb5Conf, 0o600)
	p, err := buildProvider(&cliConfig{
		User:         "alice",
		Realm:        "TEST.REALM",
		CfgFile:      cfg,
		PasswordFile: "/nonexistent/password",
	})
	if err == nil {
		t.Fatal("expected error for missing password file, got nil")
	}
	if p != nil {
		t.Error("provider must be nil on error")
	}
	if !strings.Contains(err.Error(), "password") {
		t.Errorf("error = %v, want password-related failure", err)
	}
}

// TestBuildProviderGokrb5InsecurePasswordPerms pins the security behaviour that
// a group/other-readable password file is rejected.
func TestBuildProviderGokrb5InsecurePasswordPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits not enforced on Windows")
	}
	cfg := writeFile(t, "krb5.conf", minimalKrb5Conf, 0o600)
	pw := writeFile(t, "pw", "secret\n", 0o644)
	_, err := buildProvider(&cliConfig{
		User: "alice", Realm: "TEST.REALM", CfgFile: cfg, PasswordFile: pw,
	})
	if err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("error = %v, want insecure-permissions rejection", err)
	}
}

// TestBuildProviderWrapsInCircuitBreaker is the load-bearing assertion: the
// selected provider is ALWAYS wrapped in the circuit breaker. The wrap is the
// account-lockout defence (circuit_breaker.go), so a regression that returned
// the bare provider would be a security regression, not just a behaviour change.
func TestBuildProviderWrapsInCircuitBreaker(t *testing.T) {
	cfg := writeFile(t, "krb5.conf", minimalKrb5Conf, 0o600)
	pw := writeFile(t, "pw", "secret\n", 0o600)
	p, err := buildProvider(&cliConfig{
		User:         "alice",
		Realm:        "TEST.REALM",
		CfgFile:      cfg,
		PasswordFile: pw,
		Proxy:        "proxy.example:3128",
		CBThreshold:  3,
		CBTimeout:    30 * time.Second,
	})
	if err != nil {
		t.Fatalf("buildProvider error: %v", err)
	}
	defer func() { _ = p.Close() }()
	if _, ok := p.(*proxy.CircuitBreakerTokenProvider); !ok {
		t.Fatalf("buildProvider returned %T, want *proxy.CircuitBreakerTokenProvider", p)
	}
}

// TestBuildProviderNativeUnsupportedPlatform pins the else-branch error on
// platforms without native GSS-API. On darwin the native path probes real
// credentials (non-deterministic in CI), so it is skipped there.
func TestBuildProviderNativeUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("darwin native path probes real GSS credentials; not deterministic")
	}
	p, err := buildProvider(&cliConfig{Proxy: "proxy.example:3128"})
	if err == nil {
		t.Fatal("expected native-unsupported error, got nil")
	}
	if p != nil {
		t.Error("provider must be nil on error")
	}
	if !strings.Contains(err.Error(), "native GSS-API") {
		t.Errorf("error = %v, want native-GSS-API message", err)
	}
}

// validCLIConfig returns a cliConfig that passes validateFlags so a test can
// change one field and assert on that change alone.
func validCLIConfig() cliConfig {
	return cliConfig{
		CBThreshold:   1,
		CBTimeout:     time.Second,
		PasswordTries: 4,
		PasswordPause: 17 * time.Minute,
		ConnectPorts:  "443",
	}
}

// TestValidateFlagsRejectsCircuitBreakerValues pins the start-up validation of
// the circuit-breaker flags. Without it each value below starts the proxy and
// silently changes the breaker: gobreaker replaces a Timeout of zero or less
// with 60s, the breaker opens on the first failure when the threshold is 0
// (ConsecutiveFailures >= 0 always holds), and a threshold above 4294967295
// wraps when narrowed to uint32.
func TestValidateFlagsRejectsCircuitBreakerValues(t *testing.T) {
	tests := []struct {
		name     string
		mutate   func(*cliConfig)
		wantFlag string
	}{
		{"threshold negative", func(c *cliConfig) { c.CBThreshold = -1 }, "-cb-threshold"},
		{"threshold zero", func(c *cliConfig) { c.CBThreshold = 0 }, "-cb-threshold"},
		{"threshold above uint32", func(c *cliConfig) { c.CBThreshold = 1 << 32 }, "-cb-threshold"},
		{"timeout zero", func(c *cliConfig) { c.CBTimeout = 0 }, "-cb-timeout"},
		{"timeout negative", func(c *cliConfig) { c.CBTimeout = -time.Second }, "-cb-timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validCLIConfig()
			tt.mutate(&cfg)
			err := validateFlags(&cfg)
			if err == nil {
				t.Fatalf("validateFlags(%+v) = nil, want an error naming %s", cfg, tt.wantFlag)
			}
			if !strings.Contains(err.Error(), tt.wantFlag) {
				t.Errorf("error = %v, want it to name %s", err, tt.wantFlag)
			}
		})
	}
}

// TestValidateFlagsAcceptsBoundaryValues pins that validation rejects only the
// values that change the breaker's behaviour: the smallest and largest usable
// threshold and the smallest positive timeout still start.
func TestValidateFlagsAcceptsBoundaryValues(t *testing.T) {
	for _, mutate := range []func(*cliConfig){
		func(c *cliConfig) {
			c.CBThreshold = 1
			c.CBTimeout = time.Nanosecond
		},
		func(c *cliConfig) {
			c.CBThreshold = 1<<32 - 1
			c.CBTimeout = time.Second
		},
	} {
		cfg := validCLIConfig()
		mutate(&cfg)
		if err := validateFlags(&cfg); err != nil {
			t.Errorf("validateFlags(%+v) = %v, want nil", cfg, err)
		}
	}
}

// TestValidateFlagsConnectPorts pins HTTP-2 startup handling: an empty value,
// or a list with no port token, is rejected; an explicit wildcard is accepted.
func TestValidateFlagsConnectPorts(t *testing.T) {
	for _, value := range []string{"443", "443,8443", "*", " * ", "443, , "} {
		cfg := validCLIConfig()
		cfg.ConnectPorts = value
		if err := validateFlags(&cfg); err != nil {
			t.Errorf("validateFlags(connect-ports=%q) = %v, want nil", value, err)
		}
	}
	for _, value := range []string{"", ",", " , ", "   ", "\t,\n"} {
		cfg := validCLIConfig()
		cfg.ConnectPorts = value
		err := validateFlags(&cfg)
		if err == nil {
			t.Errorf("validateFlags(connect-ports=%q) = nil, want an error naming -connect-ports", value)
			continue
		}
		if !strings.Contains(err.Error(), "-connect-ports") {
			t.Errorf("validateFlags(connect-ports=%q) = %v, want it to name -connect-ports", value, err)
		}
	}
}

// setCLIDuration changes the named duration flag on c.
func setCLIDuration(c *cliConfig, name string, value time.Duration) {
	switch name {
	case "dial-timeout":
		c.DialTimeout = value
	case "read-timeout":
		c.ReadTimeout = value
	case "drain-timeout":
		c.DrainTimeout = value
	case "keepalive":
		c.KeepAlive = value
	case "idle-timeout":
		c.IdleTimeout = value
	case "response-timeout":
		c.ResponseTimeout = value
	case "tunnel-setup-timeout":
		c.TunnelSetupTimeout = value
	case "cb-timeout":
		c.CBTimeout = value
	case "password-pause":
		c.PasswordPause = value
	}
}

// TestValidateFlagsDurations pins HTTP-10: negative durations are rejected at
// startup, while zero keeps its meaning where the flag allows zero.
func TestValidateFlagsDurations(t *testing.T) {
	names := []string{
		"dial-timeout",
		"read-timeout",
		"drain-timeout",
		"keepalive",
		"idle-timeout",
		"response-timeout",
		"tunnel-setup-timeout",
		"cb-timeout",
		"password-pause",
	}
	for _, name := range names {
		t.Run(name+" negative", func(t *testing.T) {
			cfg := validCLIConfig()
			setCLIDuration(&cfg, name, -time.Second)
			err := validateFlags(&cfg)
			if err == nil {
				t.Fatalf("validateFlags(-%s=-1s) = nil, want an error naming -%s", name, name)
			}
			if !strings.Contains(err.Error(), "-"+name) {
				t.Errorf("error = %v, want it to name -%s", err, name)
			}
		})
	}
	for _, name := range []string{
		"dial-timeout",
		"read-timeout",
		"drain-timeout",
		"keepalive",
		"idle-timeout",
		"response-timeout",
		"tunnel-setup-timeout",
	} {
		t.Run(name+" zero allowed", func(t *testing.T) {
			cfg := validCLIConfig()
			setCLIDuration(&cfg, name, 0)
			if err := validateFlags(&cfg); err != nil {
				t.Errorf("validateFlags(-%s=0) = %v, want nil", name, err)
			}
		})
	}
	for _, name := range []string{"cb-timeout", "password-pause"} {
		t.Run(name+" zero rejected", func(t *testing.T) {
			cfg := validCLIConfig()
			setCLIDuration(&cfg, name, 0)
			err := validateFlags(&cfg)
			if err == nil {
				t.Fatalf("validateFlags(-%s=0) = nil, want an error naming -%s", name, name)
			}
			if !strings.Contains(err.Error(), "-"+name) {
				t.Errorf("error = %v, want it to name -%s", err, name)
			}
		})
	}
}

// TestValidateFlagsPasswordTries pins the BREAKER-15 range: 0 switches the
// proof limit off, values above uint32 are rejected.
func TestValidateFlagsPasswordTries(t *testing.T) {
	for _, value := range []int64{0, 1, passwordTriesMax} {
		cfg := validCLIConfig()
		cfg.PasswordTries = value
		if err := validateFlags(&cfg); err != nil {
			t.Errorf("validateFlags(password-tries=%d) = %v, want nil", value, err)
		}
	}
	for _, value := range []int64{-1, passwordTriesMax + 1} {
		cfg := validCLIConfig()
		cfg.PasswordTries = value
		err := validateFlags(&cfg)
		if err == nil {
			t.Errorf("validateFlags(password-tries=%d) = nil, want an error naming -password-tries", value)
			continue
		}
		if !strings.Contains(err.Error(), "-password-tries") {
			t.Errorf("validateFlags(password-tries=%d) = %v, want it to name -password-tries", value, err)
		}
	}
}

// TestBuildConfigWiresTunnelSetupTimeout pins that the parsed flag reaches the
// proxy configuration.
func TestBuildConfigWiresTunnelSetupTimeout(t *testing.T) {
	c, _, err := parseFlags([]string{
		"-proxy", "proxy.example:3128",
		"-tunnel-setup-timeout", "3m",
	})
	if err != nil {
		t.Fatalf("parseFlags error: %v", err)
	}
	cfg := buildConfig(c, nil, "test-pseudonym")
	if cfg.TunnelSetupTimeout != 3*time.Minute {
		t.Errorf("Config.TunnelSetupTimeout = %v, want 3m", cfg.TunnelSetupTimeout)
	}
}

func TestBuildConfigShortDialTimeout(t *testing.T) {
	c := validCLIConfig()
	c.DialTimeout = 200 * time.Millisecond
	cfg := buildConfig(&c, nil, "test-pseudonym")
	d := cfg.UpstreamTLS.Dialer
	if cfg.DialTimeout != c.DialTimeout || d.Timeout != c.DialTimeout {
		t.Fatalf("direct timeout %v, upstream timeout %v", cfg.DialTimeout, d.Timeout)
	}
	// Zero selects Go's default delay of 300 ms, after this deadline.
	if d.FallbackDelay <= 0 || d.FallbackDelay >= c.DialTimeout {
		t.Fatalf("fallback delay %v leaves no time for the other address family", d.FallbackDelay)
	}
}

// TestValidateFlagsAcceptsDefaults pins that the shipped defaults keep working.
func TestValidateFlagsAcceptsDefaults(t *testing.T) {
	c, _, err := parseFlags(nil)
	if err != nil {
		t.Fatalf("parseFlags(nil) error: %v", err)
	}
	if err := validateFlags(c); err != nil {
		t.Fatalf("validateFlags(defaults) = %v, want nil", err)
	}
}

// TestCLIRejectsOutOfRangeThresholds checks the CLI contract: invalid ranges
// produce a clear range error and exit 1, rather than a flag parse error (2).
func TestCLIRejectsOutOfRangeThresholds(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "spnego-proxy.exe")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".").CombinedOutput(); err != nil { //nolint:gosec // G204: fixed build command; output path comes from t.TempDir().
		t.Fatalf("build CLI: %v\n%s", err, out)
	}
	for _, value := range []string{"-1", "0", "4294967296"} {
		t.Run(value, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), bin, "-proxy", "proxy.example:3128", "-cb-threshold", value) //nolint:gosec // G204: binary built above in t.TempDir(); arguments are fixed test values.
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("CLI error = %v, want exit 1\n%s", err, out)
			}
			want := "-cb-threshold must be between 1 and 4294967295, got " + value
			if !strings.Contains(string(out), want) {
				t.Fatalf("CLI output = %s, want range error %q", out, want)
			}
		})
	}
}

func TestInvalidPasswordLimitsReportBounds(t *testing.T) {
	cfg := validCLIConfig()
	cfg.PasswordTries = -2
	if err := validateFlags(&cfg); err == nil || err.Error() != "-password-tries must be between 0 and 4294967295" {
		t.Errorf("tries diagnostic = %v", err)
	}
	cfg = validCLIConfig()
	cfg.PasswordPause = -2 * time.Second
	if err := validateFlags(&cfg); err == nil || err.Error() != "-password-pause must be greater than 0" {
		t.Errorf("pause diagnostic = %v", err)
	}
}
