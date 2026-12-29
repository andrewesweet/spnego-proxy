package proxy

import (
	"bufio"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func withForwardingConfig(cfg ForwardingConfig) func(*ProxyUnderTest) {
	return func(p *ProxyUnderTest) {
		p.SetForwardingConfig(cfg)
	}
}

func TestForwardedDisabledByDefault(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{}))
	assertHeaderAbsent(t, rec.Header, headerForwarded)
}

// RFC 7239 §6.3.
func TestForwardedHeaderAdded(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{ForwardedEnabled: true}))

	fwd := rec.Header.Get(headerForwarded)
	if fwd == "" {
		t.Fatal("expected Forwarded header, got none")
	}
	obfRE := regexp.MustCompile(`for=_[0-9a-f]+`)
	if !obfRE.MatchString(fwd) {
		t.Errorf("Forwarded header %q: expected obfuscated for=_<hex> token", fwd)
	}
	if !strings.Contains(fwd, "proto=http") {
		t.Errorf("Forwarded header %q: expected proto=http", fwd)
	}
}

func TestForwardedChaining(t *testing.T) {
	existing := "for=192.0.2.60;proto=http;by=203.0.113.43"
	rec := proxyRoundTrip(t,
		http.Header{headerForwarded: {existing}},
		withForwardingConfig(ForwardingConfig{ForwardedEnabled: true}),
	)

	fwd := rec.Header.Get(headerForwarded)
	if fwd == "" {
		t.Fatal("expected Forwarded header, got none")
	}
	if !strings.HasPrefix(fwd, existing) {
		t.Errorf("Forwarded header %q: expected to start with existing value %q", fwd, existing)
	}
	if !strings.Contains(fwd, ", ") {
		t.Errorf("Forwarded header %q: expected comma-separated chaining", fwd)
	}
	obfRE := regexp.MustCompile(`for=_[0-9a-f]+`)
	if !obfRE.MatchString(fwd) {
		t.Errorf("Forwarded header %q: expected obfuscated for=_<hex> in appended entry", fwd)
	}
}

// RFC 7239 §6.3 obfnode: "_" 1*( ALPHA / DIGIT / "." / "_" / "-").
func TestForwardedObfuscatedFormat(t *testing.T) {
	re := regexp.MustCompile(`^_[A-Za-z0-9._-]+$`)
	for range 20 {
		id := generateObfuscatedID()
		if !strings.HasPrefix(id, "_") {
			t.Errorf("generateObfuscatedID() = %q: missing underscore prefix", id)
		}
		hex := id[1:]
		if len(hex) != 8 {
			t.Errorf("generateObfuscatedID() = %q: hex part length want 8, got %d", id, len(hex))
		}
		for _, c := range hex {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				t.Errorf("generateObfuscatedID() = %q: non-lowercase-hex char %q", id, c)
			}
		}
		if !re.MatchString(id) {
			t.Errorf("generateObfuscatedID() = %q does not match RFC 7239 obfnode pattern", id)
		}
	}
}

func TestXForwardedForDisabledByDefault(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{}))
	assertHeaderAbsent(t, rec.Header, headerXForwardedFor)
}

func TestXForwardedForAdded(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{XForwardedForEnabled: true}))

	xff := rec.Header.Get(headerXForwardedFor)
	if xff == "" {
		t.Fatal("expected X-Forwarded-For header, got none")
	}
	if !strings.Contains(xff, "127.0.0.1") {
		t.Errorf("X-Forwarded-For %q: expected 127.0.0.1 to be present", xff)
	}
}

func TestXForwardedForChaining(t *testing.T) {
	existing := "10.0.0.1"
	rec := proxyRoundTrip(t,
		http.Header{headerXForwardedFor: {existing}},
		withForwardingConfig(ForwardingConfig{XForwardedForEnabled: true}),
	)

	xff := rec.Header.Get(headerXForwardedFor)
	if !strings.HasPrefix(xff, existing) {
		t.Errorf("X-Forwarded-For %q: expected to start with existing value %q", xff, existing)
	}
	if !strings.Contains(xff, ", 127.0.0.1") {
		t.Errorf("X-Forwarded-For %q: expected appended 127.0.0.1", xff)
	}
}

func TestXForwardedProtoAddedWithXFF(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{XForwardedForEnabled: true}))

	if got := rec.Header.Get(headerXForwardedProto); got != "http" {
		t.Errorf("X-Forwarded-Proto: want %q, got %q", "http", got)
	}
}

func TestXForwardedProtoReplaced(t *testing.T) {
	rec := proxyRoundTrip(t,
		http.Header{headerXForwardedProto: {"https", "untrusted"}},
		withForwardingConfig(ForwardingConfig{XForwardedForEnabled: true}),
	)

	if got := rec.Header.Get(headerXForwardedProto); got != "http" || len(rec.Header.Values(headerXForwardedProto)) != 1 {
		t.Errorf("X-Forwarded-Proto: want %q, got %q", "http", got)
	}
}

func TestXForwardedProtoAbsentWhenDisabled(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{}))
	assertHeaderAbsent(t, rec.Header, headerXForwardedProto)
}

func TestXForwardedHostAddedWithXFF(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{XForwardedForEnabled: true}))

	if got := rec.Header.Get(headerXForwardedHost); got != "example.com" {
		t.Errorf("X-Forwarded-Host: want %q, got %q", "example.com", got)
	}
}

func TestXForwardedHostReplaced(t *testing.T) {
	rec := proxyRoundTrip(t,
		http.Header{headerXForwardedHost: {"original.example.com", "untrusted"}},
		withForwardingConfig(ForwardingConfig{XForwardedForEnabled: true}),
	)

	if got := rec.Header.Get(headerXForwardedHost); got != "example.com" || len(rec.Header.Values(headerXForwardedHost)) != 1 {
		t.Errorf("X-Forwarded-Host: want %q, got %q", "example.com", got)
	}
}

func TestXForwardedHostAbsentWhenDisabled(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{}))
	assertHeaderAbsent(t, rec.Header, headerXForwardedHost)
}

func TestBothForwardingHeadersEnabled(t *testing.T) {
	cfg := ForwardingConfig{
		ForwardedEnabled:     true,
		XForwardedForEnabled: true,
	}
	rec := proxyRoundTrip(t, nil, withForwardingConfig(cfg))

	if fwd := rec.Header.Get(headerForwarded); fwd == "" {
		t.Error("expected Forwarded header, got none")
	}
	if xff := rec.Header.Get(headerXForwardedFor); xff == "" {
		t.Error("expected X-Forwarded-For header, got none")
	}
	if xfp := rec.Header.Get(headerXForwardedProto); xfp != "http" {
		t.Errorf("X-Forwarded-Proto: want %q, got %q", "http", xfp)
	}
	if xfh := rec.Header.Get(headerXForwardedHost); xfh != "example.com" {
		t.Errorf("X-Forwarded-Host: want %q, got %q", "example.com", xfh)
	}
}

func TestGenerateObfuscatedIDUniqueness(t *testing.T) {
	seen := make(map[string]bool)
	for range 20 {
		id := generateObfuscatedID()
		if seen[id] {
			t.Errorf("generateObfuscatedID() produced duplicate %q in 20 iterations", id)
		}
		seen[id] = true
	}
}

func TestForwardingHeadersDoNotAffectVia(t *testing.T) {
	cfg := ForwardingConfig{
		ForwardedEnabled:     true,
		XForwardedForEnabled: true,
	}
	rec := proxyRoundTrip(t, nil, withForwardingConfig(cfg))

	via := rec.Header.Get(headerVia)
	if via == "" {
		t.Error("Via header absent when forwarding headers enabled")
	}
	if !strings.Contains(via, testPseudonym) {
		t.Errorf("Via header %q does not contain testPseudonym %q", via, testPseudonym)
	}
}

func TestForwardingHeadersDoNotAffectProxyAuthorization(t *testing.T) {
	cfg := ForwardingConfig{
		ForwardedEnabled:     true,
		XForwardedForEnabled: true,
	}
	rec := proxyRoundTrip(t, nil, withForwardingConfig(cfg))

	assertHeaderPresent(t, rec.Header, headerProxyAuthorization, fmt.Sprintf("Negotiate %s", "test-token"))
}

func TestAppendedHeadersKeepEveryFieldLine(t *testing.T) {
	req := proxyRoundTrip(t, http.Header{
		headerVia:           {"1.1 a", "1.0 b, 1.1 c"},
		headerXForwardedFor: {"10.0.0.1", "10.0.0.2"},
		headerForwarded:     {"for=_a", "for=_b"},
		"X-Untouched":       {"one", "two"},
	}, func(p *ProxyUnderTest) {
		p.SetForwardingConfig(ForwardingConfig{ForwardedEnabled: true, XForwardedForEnabled: true})
	})

	assertHeaderPresent(t, req.Header, headerVia, "1.1 a, 1.0 b, 1.1 c, 1.1 "+testPseudonym)
	assertHeaderPresent(t, req.Header, headerXForwardedFor, "10.0.0.1, 10.0.0.2, 127.0.0.1")
	if got := req.Header.Get(headerForwarded); !strings.HasPrefix(got, "for=_a, for=_b, for=_") {
		t.Errorf("Forwarded = %q, want both existing elements before the proxy's", got)
	}
	if got := req.Header.Values("X-Untouched"); !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("X-Untouched = %q, want both field lines unchanged", got)
	}
}

func TestResponseViaKeepsEveryFieldLine(t *testing.T) {
	tests := []struct {
		name, method string
		direct       bool
	}{
		{"upstream", http.MethodGet, false},
		{"noproxy direct", http.MethodGet, true},
		{"CONNECT", http.MethodConnect, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			origin := startRawInterimOrigin(t, "", func(*http.Request) string {
				return "HTTP/1.1 200 OK\r\nVia: 1.1 a\r\nVia: 1.1 b\r\nContent-Length: 0\r\n\r\n"
			})
			conn := sendThrough(t, origin, tc.method, tc.direct)
			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: tc.method})
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			_ = resp.Body.Close()
			if tc.method == http.MethodConnect {
				want := []string{"1.1 a", "1.1 b", "1.1 " + testPseudonym}
				if got := resp.Header.Values(headerVia); !slices.Equal(got, want) {
					t.Errorf("CONNECT Via lines = %q, want %q", got, want)
				}
				return
			}
			assertHeaderPresent(t, resp.Header, headerVia, "1.1 a, 1.1 b, 1.1 "+testPseudonym)
		})
	}
}

func TestA2_LoopDetectedOnLaterViaLine(t *testing.T) {
	resp, reqs := proxyRawRoundTrip(t, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"+
		"Via: 1.1 other\r\nVia: 1.1 "+testPseudonym+"\r\n\r\n")
	defer func() { _ = resp.Body.Close() }()
	assertProxyStatus(t, resp, http.StatusBadGateway, errorTypeProxyLoopDetected)
	if len(reqs) != 0 {
		t.Errorf("upstream received %d requests, want none", len(reqs))
	}
}
