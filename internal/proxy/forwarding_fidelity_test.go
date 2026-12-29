package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// RFC 9110 §5.3.
func TestForwardingC1_SameNameHeaderOrderPreserved(t *testing.T) {
	raw := "GET http://example.com/c1 HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"X-Custom: alpha\r\n" +
		"X-Custom: beta\r\n" +
		"X-Custom: gamma\r\n" +
		"\r\n"

	resp, reqs := proxyRawRoundTrip(t, raw)
	defer func() { _ = resp.Body.Close() }()
	assertStatusCode(t, resp, http.StatusOK)

	if len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}

	got := reqs[0].Header["X-Custom"]
	want := []string{"alpha", "beta", "gamma"}
	if len(got) != len(want) {
		t.Fatalf("X-Custom header: want %v (len %d), got %v (len %d)", want, len(want), got, len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("X-Custom[%d]: want %q, got %q", i, want[i], got[i])
		}
	}
}

// RFC 9110 §5.1.
func TestForwardingC2_UnrecognizedHeadersForwarded(t *testing.T) {
	upReq := proxyRoundTrip(t, http.Header{
		"X-Exotic-Widget": {"foo"},
	})

	assertHeaderPresent(t, upReq.Header, "X-Exotic-Widget", "foo")
}

func TestForwardingC2_MultipleUnrecognizedHeadersForwarded(t *testing.T) {
	upReq := proxyRoundTrip(t, http.Header{
		"X-App-Request-Id": {"req-abc-123"},
		"X-Trace-Context":  {"traceparent=00-abc"},
		"X-Custom-Vendor":  {"v1.2.3"},
	})

	assertHeaderPresent(t, upReq.Header, "X-App-Request-Id", "req-abc-123")
	assertHeaderPresent(t, upReq.Header, "X-Trace-Context", "traceparent=00-abc")
	assertHeaderPresent(t, upReq.Header, "X-Custom-Vendor", "v1.2.3")
}

// RFC 9112 §3.2.2.
func TestForwardingC3_HostRegeneratedFromRequestTarget(t *testing.T) {
	raw := "GET http://example.com/c3 HTTP/1.1\r\n" +
		"Host: other.com\r\n" +
		"\r\n"

	resp, reqs := proxyRawRoundTrip(t, raw)
	defer func() { _ = resp.Body.Close() }()
	assertStatusCode(t, resp, http.StatusOK)

	if len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}

	if got := reqs[0].Host; got != "example.com" {
		t.Errorf("upstream Host: want %q, got %q", "example.com", got)
	}
}

// RFC 9112 §3.2.2.
func TestForwardingC4_PathAndQueryPreserved(t *testing.T) {
	targetPath := "/path/to/resource"
	targetQuery := "q=1&r=2%20"
	raw := "GET http://example.com" + targetPath + "?" + targetQuery + " HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"\r\n"

	resp, reqs := proxyRawRoundTrip(t, raw)
	defer func() { _ = resp.Body.Close() }()
	assertStatusCode(t, resp, http.StatusOK)

	if len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}

	upReq := reqs[0]
	if upReq.URL.Path != targetPath {
		t.Errorf("upstream path: want %q, got %q", targetPath, upReq.URL.Path)
	}
	if upReq.URL.RawQuery != targetQuery {
		t.Errorf("upstream query: want %q, got %q", targetQuery, upReq.URL.RawQuery)
	}
}

// RFC 9110 §11.7.2.
func TestForwardingC5_AuthorizationPassedThrough(t *testing.T) {
	upReq := proxyRoundTrip(t, http.Header{
		"Authorization": {"Bearer token123"},
	})

	assertHeaderPresent(t, upReq.Header, "Authorization", "Bearer token123")
}

func TestForwardingC5_AuthorizationWithUserinfo(t *testing.T) {
	const auth = "Basic dXNlcjpwYXNz"
	const path = "/a@b?q=@value"
	for _, route := range []string{"upstream", "direct"} {
		t.Run(route, func(t *testing.T) {
			server := NewMockUpstreamProxy(t, nil)
			t.Cleanup(server.Close)
			host := server.Addr()
			proxy := NewProxyUnderTest(t, host)
			t.Cleanup(proxy.Close)
			want := "http://" + host + path
			if route == "direct" {
				proxy.SetNoProxy(NewNoProxyMatcher("*"))
				want = path
			}
			client := dialRawClient(t, proxy.Addr())
			raw := "GET http://other:sample@" + host + path + " HTTP/1.1\r\nHost: " + host +
				"\r\nAuthorization: " + auth + "\r\nConnection: close\r\n\r\n"
			if _, err := io.WriteString(client, raw); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			assertStatusCode(t, resp, http.StatusOK)
			requests := server.Requests()
			if len(requests) != 1 {
				t.Fatalf("received %d requests, want one", len(requests))
			}
			req := requests[0]
			if req.RequestURI != want || req.Host != host {
				t.Errorf("target %q, host %q, want %q and %q", req.RequestURI, req.Host, want, host)
			}
			if values := req.Header.Values("Authorization"); len(values) != 1 || values[0] != auth {
				t.Error("expected exactly the client's Authorization field")
			}
		})
	}
}

func TestForwardingC5_AuthorizationNotModifiedForDifferentSchemes(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"Bearer", "Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig"},
		{"Basic", "Basic dXNlcjpwYXNz"},
		{"NTLM", "NTLM TlRMTVNTUA"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upReq := proxyRoundTrip(t, http.Header{
				"Authorization": {tc.value},
			})
			assertHeaderPresent(t, upReq.Header, "Authorization", tc.value)
		})
	}
}

// RFC 9110 §7.7.
func TestForwardingC7_NoTransformBodyPreserved(t *testing.T) {
	const body = "exact body content: binary\xFF\x00\x01"

	upstream := NewMockUpstreamProxy(t, func(_ *http.Request) *http.Response {
		return &http.Response{
			StatusCode: http.StatusOK,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header: http.Header{
				"Cache-Control":   {"no-transform"},
				headerContentType: {"application/octet-stream"},
			},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
		}
	})
	t.Cleanup(upstream.Close)

	proxy := NewProxyUnderTest(t, upstream.Addr())
	t.Cleanup(proxy.Close)

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	req, _ := http.NewRequest("GET", "http://example.com/c7", nil)
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	assertStatusCode(t, resp, http.StatusOK)

	assertHeaderPresent(t, resp.Header, "Cache-Control", "no-transform")

	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(got) != body {
		t.Errorf("body: want %q (%d bytes), got %q (%d bytes)", body, len(body), got, len(got))
	}
}

// RFC 9110 §11.7.2.
func TestForwardingB3_ProxyAuthenticateNotForwardedToClient(t *testing.T) {
	respFunc := func(_ *http.Request) *http.Response {
		return &http.Response{
			StatusCode: http.StatusOK,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header: http.Header{
				headerProxyAuthenticate: {"Negotiate"},
			},
			Body:          http.NoBody,
			ContentLength: 0,
		}
	}

	raw := "GET http://example.com/b3 HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"\r\n"

	resp, _ := proxyRawRoundTripWithUpstream(t, raw, respFunc)
	defer func() { _ = resp.Body.Close() }()
	assertStatusCode(t, resp, http.StatusOK)

	assertHeaderAbsent(t, resp.Header, headerProxyAuthenticate)
}
