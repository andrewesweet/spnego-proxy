package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LogLevel is the dynamic log level for the proxy's slog handler; it
// defaults to Info and can be raised to Debug via the -debug flag.
var LogLevel = new(slog.LevelVar) // default Info

// ConnectPortWildcard is the sentinel value meaning "allow all ports" in the
// -connect-ports flag and connectPortAllowed logic.
const ConnectPortWildcard = "*"

// copyBufPool pools 32 KiB buffers used by idleCopy to avoid a heap
// allocation on every tunnel connection.
var copyBufPool = sync.Pool{New: func() any { b := make([]byte, 32*1024); return &b }}

// normalizeSPN converts an explicit SPN between GSS-API hostbased format
// (service@host) and Kerberos principal format (service/host) so the user
// need not know which backend is active. targetSep is the separator the
// active backend expects ('@' for GSS-API, '/' for gokrb5); alternateSep
// is the other backend's separator.
func normalizeSPN(spn string, targetSep, alternateSep byte) string {
	if strings.IndexByte(spn, targetSep) >= 0 {
		return spn // already contains the target separator
	}
	if i := strings.IndexByte(spn, alternateSep); i >= 0 {
		return spn[:i] + string(targetSep) + spn[i+1:]
	}
	return spn // no recognized separator; return as-is
}

// ForwardingConfig controls which forwarding headers the proxy injects into
// outbound requests.
//
// Both fields default to false (disabled) to preserve the existing behaviour
// where no forwarding headers are added. Operators opt in via CLI flags.
type ForwardingConfig struct {
	// ForwardedEnabled enables the RFC 7239 Forwarded header (H1).
	// The header uses an obfuscated identifier for the client address.
	ForwardedEnabled bool

	// XForwardedForEnabled enables the de-facto X-Forwarded-For header (H2)
	// and, when the headers are absent, also sets X-Forwarded-Proto (H3) and
	// X-Forwarded-Host (H4).
	XForwardedForEnabled bool
}

// Config groups the non-connection parameters for handleClient.
type Config struct {
	tunnels *sync.RWMutex   // joins committed tunnels at the drain deadline
	force   context.Context // cancelled only at the drain deadline
	// clientKeepAlive is set if accepted connections have the settings of KeepAlive.
	clientKeepAlive bool
	loopAfter       int // for tests, replaces loopAfterRequests if it is not 0
	Upstream        string
	Provider        TokenProvider
	Pseudonym       string
	DialTimeout     time.Duration
	ReadTimeout     time.Duration
	KeepAlive       time.Duration
	IdleTimeout     time.Duration
	// ResponseTimeout limits each wait for the next bytes of a response from
	// the upstream proxy or a direct target; 0 or less means no limit.
	ResponseTimeout time.Duration
	// TunnelSetupTimeout limits setting up a tunnel from the admission of a
	// CONNECT to its outcome; 0 or less means no limit.
	TunnelSetupTimeout time.Duration
	MaxConns           int // concurrent client connections; 0 or less means no limit
	ConnectPorts       []string
	AllowedIPs         []*net.IPNet
	NoProxy            *NoProxyMatcher
	Forwarding         ForwardingConfig
	UpstreamTLS        UpstreamTLSConfig
}

// TokenProvider acquires SPNEGO tokens for proxy authentication.
type TokenProvider interface {
	// GetToken returns a base64-encoded SPNEGO token.
	GetToken() (string, error)
	// Close cleans up any resources.
	Close() error
}

// SplitCSV splits a comma-separated string into trimmed, non-empty tokens.
func SplitCSV(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// ParseAllowList parses a comma-separated string of IPs and CIDR ranges
// into a slice of *net.IPNet entries for use with ipAllowed.
func ParseAllowList(s string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, entry := range SplitCSV(s) {
		if strings.Contains(entry, "/") {
			_, ipNet, err := net.ParseCIDR(entry)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", entry, err)
			}
			nets = append(nets, ipNet)
		} else {
			ip := net.ParseIP(entry)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP address: %q", entry)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return nets, nil
}

// ipAllowed returns true if the given IP is in the allow list.
// A nil or empty allow list permits all IPs.
func ipAllowed(ip net.IP, allowList []*net.IPNet) bool {
	if len(allowList) == 0 {
		return true
	}
	// RFC 4291: an IPv4-mapped IPv6 address denotes the same host as the bare
	// IPv4 address. Canonicalise to the 4-byte form so allowlist identity is
	// consistent regardless of which form the client connected with.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range allowList {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// connectPortAllowed reports whether port is in the allowed set.
// An empty allowedPorts slice means all ports are permitted.
func connectPortAllowed(port string, allowedPorts []string) bool {
	return len(allowedPorts) == 0 || slices.ContainsFunc(allowedPorts, func(p string) bool {
		return p == ConnectPortWildcard || strings.TrimLeft(p, "0") == strings.TrimLeft(port, "0")
	})
}

// connectTargetPort returns the port of a CONNECT request target. It reports
// false unless the target is host:port with a port from 1 to 65535: RFC 9110
// §9.3.6 gives CONNECT no default port and requires an empty or invalid one to
// be rejected.
func connectTargetPort(target string) (port string, ok bool) {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || !isValidHost(target) {
		return "", false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return port, err == nil && n > 0
}
