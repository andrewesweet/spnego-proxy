package proxy

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

func scopeNoProxyForDifferential(raw string) (string, bool) {
	var kept []string
	for tok := range strings.SplitSeq(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		switch {
		case strings.HasPrefix(tok, ".") && len(tok) > 1:
			kept = append(kept, tok)
		case isParsablePrefix(tok):
			kept = append(kept, tok)
		case isParsableAddr(tok):
			kept = append(kept, tok)
		}
	}
	return strings.Join(kept, ","), len(kept) > 0
}

func isParsableAddr(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

func isParsablePrefix(s string) bool {
	_, err := netip.ParsePrefix(s)
	return err == nil
}

func canonicalHost(raw string) string {
	h := raw
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return strings.ToLower(h)
}

func differentiableHost(h string) bool {
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	for i := range len(h) {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}

// golang.org/x/net/http/httpproxy is not the oracle: it pulls in golang.org/x/text as a new dependency.
func referenceNoProxyBypass(scoped, host string) bool {
	hostIP, _ := netip.ParseAddr(host)
	for tok := range strings.SplitSeq(scoped, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, ".") {
			suffix := strings.ToLower(tok)
			if host == suffix[1:] || strings.HasSuffix(host, suffix) {
				return true
			}
			continue
		}
		if pfx, err := netip.ParsePrefix(tok); err == nil {
			if hostIP.IsValid() && pfx.Contains(hostIP) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(tok); err == nil {
			if hostIP.IsValid() && hostIP == a {
				return true
			}
		}
	}
	return false
}

func FuzzNoProxyMatch(f *testing.F) {
	f.Add(".corp.com", "foo.corp.com")
	f.Add(".corp.com", "corp.com")
	f.Add("10.0.0.0/8", "10.1.2.3")
	f.Add("192.168.1.5", "192.168.1.5:443")
	f.Add("*", "anything")
	f.Add("*.corp.com", "a.corp.com")
	f.Add("", "x")
	f.Add(".com", "sub..com")
	f.Add("[::1", "[::1")
	f.Add("\x00", "\x00")
	f.Add(".x", "A.X")
	f.Add("1.2.3.0/24", "1.2.3.255")
	f.Add("corp.com.", "corp.com")
	f.Add("fd00::/8", "[fd00::1]:443")

	f.Fuzz(func(t *testing.T, rawPatterns, rawHost string) {
		_, _ = NewNoProxyMatcher(rawPatterns).Match(rawHost)

		scoped, ok := scopeNoProxyForDifferential(rawPatterns)
		if !ok {
			return
		}
		host := canonicalHost(rawHost)
		if !differentiableHost(host) {
			return
		}

		ourBypass, _ := NewNoProxyMatcher(scoped).Match(rawHost)
		refBypass := referenceNoProxyBypass(scoped, host)

		if ourBypass != refBypass {
			t.Fatalf("noproxy bypass divergence: patterns=%q rawHost=%q host=%q ourBypass=%v refBypass=%v",
				scoped, rawHost, host, ourBypass, refBypass)
		}
	})
}
