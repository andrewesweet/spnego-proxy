package proxy

import (
	"cmp"
	"net"
	"net/netip"
	"os"
	"strings"
)

type noProxyRuleKind int

const (
	ruleHostname noProxyRuleKind = iota
	ruleWildcard
	ruleIP
	ruleCIDR
	ruleAll
)

type noProxyRule struct {
	raw    string
	kind   noProxyRuleKind
	host   string
	suffix string
	ip     netip.Addr
	prefix netip.Prefix
}

// NoProxyMatcher matches hosts against pre-parsed no-proxy bypass patterns.
type NoProxyMatcher struct {
	rules []noProxyRule
}

// NewNoProxyMatcher parses a comma-separated list of no-proxy bypass patterns.
func NewNoProxyMatcher(patterns string) *NoProxyMatcher {
	m := &NoProxyMatcher{}
	for _, pat := range SplitCSV(patterns) {
		rule := noProxyRule{raw: pat}
		if pat == "*" {
			rule.kind = ruleAll
		} else if prefix, err := netip.ParsePrefix(pat); err == nil {
			rule.kind = ruleCIDR
			rule.prefix = prefix
		} else if ip, err := netip.ParseAddr(pat); err == nil {
			rule.kind = ruleIP
			rule.ip = ip
		} else if suffix := strings.TrimPrefix(pat, "*"); strings.HasPrefix(suffix, ".") {
			rule.kind = ruleWildcard
			rule.suffix = strings.ToLower(suffix)
		} else {
			rule.kind = ruleHostname
			rule.host = strings.ToLower(pat)
		}
		m.rules = append(m.rules, rule)
	}
	return m
}

func (r noProxyRule) matches(host string, hostIP netip.Addr) bool {
	switch r.kind {
	case ruleAll:
		return true
	case ruleHostname:
		return host == r.host
	case ruleWildcard:
		return host == r.suffix[1:] || strings.HasSuffix(host, r.suffix)
	case ruleIP:
		return hostIP == r.ip
	default:
		return r.prefix.Contains(hostIP)
	}
}

// Match reports whether host is covered by any bypass pattern and returns the matching pattern.
func (m *NoProxyMatcher) Match(host string) (matched bool, pattern string) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = stripIPv6Brackets(host)
	}
	host = strings.ToLower(host)

	hostIP, _ := netip.ParseAddr(host)

	for _, rule := range m.rules {
		if rule.matches(host, hostIP) {
			return true, rule.raw
		}
	}
	return false, ""
}

// ResolveNoProxy returns the effective no-proxy value: flagValue, then NO_PROXY, then no_proxy.
func ResolveNoProxy(flagValue string) string {
	return cmp.Or(flagValue, os.Getenv("NO_PROXY"), os.Getenv("no_proxy"))
}
