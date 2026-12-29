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

// withForwardingConfig returns a ProxyUnderTest setup function that applies
// the given ForwardingConfig. Used with proxyRoundTrip and proxyRawRoundTrip.
func withForwardingConfig(cfg ForwardingConfig) func(*ProxyUnderTest) {
	return func(p *ProxyUnderTest) {
		p.SetForwardingConfig(cfg)
	}
}

// ---------------------------------------------------------------------------
// H1: Forwarded header (RFC 7239)
// ---------------------------------------------------------------------------

// TestForwardedDisabledByDefault verifies that the Forwarded header is NOT
// added when ForwardingConfig.ForwardedEnabled is false (the zero value).
func TestForwardedDisabledByDefault(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{}))
	assertHeaderAbsent(t, rec.Header, headerForwarded)
}

// TestForwardedHeaderAdded verifies that when ForwardedEnabled is true the
// proxy injects a Forwarded header whose "for" token matches the RFC 7239
// §6.3 obfuscated identifier format (_xxxxxxxx).
func TestForwardedHeaderAdded(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{ForwardedEnabled: true}))

	fwd := rec.Header.Get(headerForwarded)
	if fwd == "" {
		t.Fatal("expected Forwarded header, got none")
	}
	// Must contain an obfuscated "for" token: for=_<hex>
	obfRE := regexp.MustCompile(`for=_[0-9a-f]+`)
	if !obfRE.MatchString(fwd) {
		t.Errorf("Forwarded header %q: expected obfuscated for=_<hex> token", fwd)
	}
	// Must contain proto=http
	if !strings.Contains(fwd, "proto=http") {
		t.Errorf("Forwarded header %q: expected proto=http", fwd)
	}
}

// TestForwardedChaining verifies that when the client sends a pre-existing
// Forwarded header, the proxy appends its entry rather than replacing it.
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
	// Original value must be preserved at the start.
	if !strings.HasPrefix(fwd, existing) {
		t.Errorf("Forwarded header %q: expected to start with existing value %q", fwd, existing)
	}
	// Must contain a comma-separated new entry.
	if !strings.Contains(fwd, ", ") {
		t.Errorf("Forwarded header %q: expected comma-separated chaining", fwd)
	}
	// The new entry must include an obfuscated for token.
	obfRE := regexp.MustCompile(`for=_[0-9a-f]+`)
	if !obfRE.MatchString(fwd) {
		t.Errorf("Forwarded header %q: expected obfuscated for=_<hex> in appended entry", fwd)
	}
}

// TestForwardedObfuscatedFormat verifies the exact token format: _<8 lowercase
// hex chars> (generateObfuscatedID uses 4 random bytes -> 8 hex chars) and
// that the output matches the RFC 7239 section 6.3 obfnode production:
// "_" 1*( ALPHA / DIGIT / "." / "_" / "-").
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

// ---------------------------------------------------------------------------
// H2: X-Forwarded-For
// ---------------------------------------------------------------------------

// TestXForwardedForDisabledByDefault verifies that X-Forwarded-For is NOT
// added when ForwardingConfig.XForwardedForEnabled is false (the zero value).
func TestXForwardedForDisabledByDefault(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{}))
	assertHeaderAbsent(t, rec.Header, headerXForwardedFor)
}

// TestXForwardedForAdded verifies that when XForwardedForEnabled is true, the
// proxy adds an X-Forwarded-For header containing the client IP (127.0.0.1).
func TestXForwardedForAdded(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{XForwardedForEnabled: true}))

	xff := rec.Header.Get(headerXForwardedFor)
	if xff == "" {
		t.Fatal("expected X-Forwarded-For header, got none")
	}
	// The proxy test client connects from 127.0.0.1.
	if !strings.Contains(xff, "127.0.0.1") {
		t.Errorf("X-Forwarded-For %q: expected 127.0.0.1 to be present", xff)
	}
}

// TestXForwardedForChaining verifies that an existing X-Forwarded-For value
// is preserved and the new IP is appended.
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

// ---------------------------------------------------------------------------
// H3: X-Forwarded-Proto
// ---------------------------------------------------------------------------

// TestXForwardedProtoAddedWithXFF verifies that X-Forwarded-Proto is set to
// "http" when XForwardedForEnabled is true and the header is absent.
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

// TestXForwardedProtoAbsentWhenDisabled verifies that X-Forwarded-Proto is
// not injected when XForwardedForEnabled is false.
func TestXForwardedProtoAbsentWhenDisabled(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{}))
	assertHeaderAbsent(t, rec.Header, headerXForwardedProto)
}

// ---------------------------------------------------------------------------
// H4: X-Forwarded-Host
// ---------------------------------------------------------------------------

// TestXForwardedHostAddedWithXFF verifies that X-Forwarded-Host is set to the
// request Host when XForwardedForEnabled is true and the header is absent.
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

// TestXForwardedHostAbsentWhenDisabled verifies that X-Forwarded-Host is not
// injected when XForwardedForEnabled is false.
func TestXForwardedHostAbsentWhenDisabled(t *testing.T) {
	rec := proxyRoundTrip(t, nil, withForwardingConfig(ForwardingConfig{}))
	assertHeaderAbsent(t, rec.Header, headerXForwardedHost)
}

// ---------------------------------------------------------------------------
// Combined: both Forwarded and X-Forwarded-For enabled simultaneously
// ---------------------------------------------------------------------------

// TestBothForwardingHeadersEnabled verifies that both header families can be
// enabled at the same time without interfering with each other.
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

// ---------------------------------------------------------------------------
// generateObfuscatedID unit tests
// ---------------------------------------------------------------------------

// TestGenerateObfuscatedIDUniqueness verifies that repeated calls produce
// different values (probabilistic; failure probability is 1/2^32 per pair).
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

// ---------------------------------------------------------------------------
// Validate that forwarding headers do not interfere with existing headers
// ---------------------------------------------------------------------------

// TestForwardingHeadersDoNotAffectVia confirms that the existing Via header
// machinery is unaffected when forwarding headers are enabled.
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

// TestForwardingHeadersDoNotAffectProxyAuthorization confirms that
// Proxy-Authorization is still injected when forwarding headers are enabled.
// NewProxyUnderTest always uses "test-token" as the stub provider token.
func TestForwardingHeadersDoNotAffectProxyAuthorization(t *testing.T) {
	cfg := ForwardingConfig{
		ForwardedEnabled:     true,
		XForwardedForEnabled: true,
	}
	rec := proxyRoundTrip(t, nil, withForwardingConfig(cfg))

	assertHeaderPresent(t, rec.Header, headerProxyAuthorization, fmt.Sprintf("Negotiate %s", "test-token"))
}

// TestAppendedHeadersKeepEveryFieldLine verifies that a header the proxy
// appends to keeps the values of all its field lines, in order.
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

// TestResponseViaKeepsEveryFieldLine is the response side of the same rule, on
// both routes and in a CONNECT response.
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
			// One line with a list means the same as several lines (RFC 9110 §5.3).
			want := "1.1 a, 1.1 b, 1.1 " + testPseudonym
			if got := strings.Join(resp.Header.Values(headerVia), ", "); got != want {
				t.Errorf("Via = %q, want %q", got, want)
			}
		})
	}
}

// TestA2_LoopDetectedOnLaterViaLine verifies that the proxy finds its own
// pseudonym on any Via field line, not only the first.
func TestA2_LoopDetectedOnLaterViaLine(t *testing.T) {
	resp, reqs := proxyRawRoundTrip(t, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"+
		"Via: 1.1 other\r\nVia: 1.1 "+testPseudonym+"\r\n\r\n")
	defer func() { _ = resp.Body.Close() }()
	assertProxyStatus(t, resp, http.StatusBadGateway, errorTypeProxyLoopDetected)
	if len(reqs) != 0 {
		t.Errorf("upstream received %d requests, want none", len(reqs))
	}
}
