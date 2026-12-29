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

// LogLevel is the dynamic log level for the proxy's slog handler.
var LogLevel = new(slog.LevelVar)

// ConnectPortWildcard is the sentinel value meaning allow all ports.
const ConnectPortWildcard = "*"

var copyBufPool = sync.Pool{New: func() any { b := make([]byte, 32*1024); return &b }}

func normalizeSPN(spn string, targetSep, alternateSep byte) string {
	if strings.IndexByte(spn, targetSep) >= 0 {
		return spn
	}
	if i := strings.IndexByte(spn, alternateSep); i >= 0 {
		return spn[:i] + string(targetSep) + spn[i+1:]
	}
	return spn
}

// ForwardingConfig controls which forwarding headers the proxy injects into outbound requests.
type ForwardingConfig struct {
	// ForwardedEnabled enables the RFC 7239 Forwarded header.
	ForwardedEnabled bool

	// XForwardedForEnabled enables X-Forwarded-For, X-Forwarded-Proto and X-Forwarded-Host.
	XForwardedForEnabled bool
}

// Config groups the non-connection parameters for handleClient.
type Config struct {
	tunnels         *sync.RWMutex
	force           context.Context
	clientKeepAlive bool
	loopAfter       int
	Upstream        string
	Provider        TokenProvider
	Pseudonym       string
	DialTimeout     time.Duration
	ReadTimeout     time.Duration
	KeepAlive       time.Duration
	IdleTimeout     time.Duration
	// ResponseTimeout limits each wait for response bytes; 0 or less means no limit.
	ResponseTimeout time.Duration
	// TunnelSetupTimeout limits CONNECT tunnel setup from admission to outcome; 0 or less means no limit.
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

// ParseAllowList parses a comma-separated string of IPs and CIDR ranges into *net.IPNet entries.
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

// A nil or empty allow list permits all IPs.
func ipAllowed(ip net.IP, allowList []*net.IPNet) bool {
	if len(allowList) == 0 {
		return true
	}
	// RFC 4291: canonicalise IPv4-mapped IPv6 addresses to 4 bytes.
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

// An empty allowedPorts slice means all ports are permitted.
func connectPortAllowed(port string, allowedPorts []string) bool {
	return len(allowedPorts) == 0 || slices.ContainsFunc(allowedPorts, func(p string) bool {
		return p == ConnectPortWildcard || strings.TrimLeft(p, "0") == strings.TrimLeft(port, "0")
	})
}

// connectTargetPort returns false unless target is host:port with port 1-65535 (RFC 9110 §9.3.6).
func connectTargetPort(target string) (port string, ok bool) {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || !isValidHost(target) {
		return "", false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return port, err == nil && n > 0
}
