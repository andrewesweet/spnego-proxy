package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestB1_RFC9110_ConnectionHeaderAndNamedHeadersRemoved(t *testing.T) {
	upReq := proxyRoundTrip(t, http.Header{
		headerConnection: {"X-Custom-Hop"},
		"X-Custom-Hop":   {"secret"},
		"X-Legitimate":   {"keep-me"},
	})

	assertHeaderAbsent(t, upReq.Header, headerConnection)
	assertHeaderAbsent(t, upReq.Header, "X-Custom-Hop")
	assertHeaderPresent(t, upReq.Header, "X-Legitimate", "keep-me")
}

func TestB1_RFC9110_ConnectionHeaderMultipleValues(t *testing.T) {
	upReq := proxyRoundTrip(t, http.Header{
		headerConnection: {"X-Hop-A, X-Hop-B"},
		"X-Hop-A":        {"a-value"},
		"X-Hop-B":        {"b-value"},
		"X-End-To-End":   {"preserved"},
	})

	assertHeaderAbsent(t, upReq.Header, headerConnection)
	assertHeaderAbsent(t, upReq.Header, "X-Hop-A")
	assertHeaderAbsent(t, upReq.Header, "X-Hop-B")
	assertHeaderPresent(t, upReq.Header, "X-End-To-End", "preserved")
}

func TestHopByHop_WellKnownHeadersStripped(t *testing.T) {
	tests := []struct {
		name   string
		header string
		value  string
	}{
		{"B1/Keep-Alive", headerKeepAlive, "timeout=5"},
		{"K3/Proxy-Connection", headerProxyConnection, "keep-alive"},
		{"J2/Upgrade", headerUpgrade, "websocket"},
		{"B1/TE", headerTE, "trailers"},
		{"B1/Trailer", headerTrailer, "X-Checksum"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upReq := proxyRoundTrip(t, http.Header{tc.header: {tc.value}})
			assertHeaderAbsent(t, upReq.Header, tc.header)
		})
	}
}

func TestB2_RFC9110_ClientProxyAuthorizationConsumed(t *testing.T) {
	upReq := proxyRoundTrip(t, http.Header{
		headerProxyAuthorization: {"Basic abc123"},
	})

	pa := upReq.Header.Get(headerProxyAuthorization)
	if pa == "Basic abc123" {
		t.Error("client's Proxy-Authorization was forwarded; expected proxy's own Negotiate token")
	}
	if !strings.HasPrefix(pa, "Negotiate ") {
		t.Errorf("expected Proxy-Authorization to start with 'Negotiate ', got %q", pa)
	}
}

func TestE1_RFC9112_TEAndCLRequestRefused(t *testing.T) {
	upstream := NewMockUpstreamProxy(t, nil)
	defer upstream.Close()

	proxy := NewProxyUnderTest(t, upstream.Addr())
	defer proxy.Close()

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	raw := "GET http://example.com/e1 HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Content-Length: 100\r\n" +
		"\r\n" +
		"0\r\n" +
		"\r\n"
	if _, err := conn.Write([]byte(raw)); err != nil {
		t.Fatalf("write raw request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	assertStatusCode(t, resp, http.StatusBadRequest)
	if !resp.Close || resp.Header.Get(headerProxyStatus) != "spnego-proxy; error=http_request_error" {
		t.Errorf("error close=%v headers=%v", resp.Close, resp.Header)
	}
	if n := len(upstream.Requests()); n != 0 {
		t.Errorf("upstream received %d requests", n)
	}
}

func TestE2_RFC9112_InvalidContentLengthInResponse(t *testing.T) {
	rawUpstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = rawUpstream.Close() }()

	var wg sync.WaitGroup
	wg.Go(func() {
		conn, err := rawUpstream.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		_, _ = http.ReadRequest(reader)
		resp := "HTTP/1.1 200 OK\r\n" +
			"Content-Length: not-a-number\r\n" +
			"\r\n" +
			"body"
		_, _ = conn.Write([]byte(resp))
	})
	t.Cleanup(wg.Wait)

	proxy := NewProxyUnderTest(t, rawUpstream.Addr().String())
	defer proxy.Close()

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	req, _ := http.NewRequest("GET", "http://example.com/e2", nil)
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	assertStatusCode(t, resp, http.StatusBadGateway)
	if ps := resp.Header.Get(headerProxyStatus); !strings.Contains(ps, "http_protocol_error") {
		t.Errorf("expected Proxy-Status to contain 'http_protocol_error', got %q", ps)
	}
}

func TestE2_RFC9112_ValidContentLengthInResponsePassesThrough(t *testing.T) {
	const body = "hello"
	upstream := NewMockUpstreamProxy(t, func(_ *http.Request) *http.Response {
		return &http.Response{
			StatusCode:    http.StatusOK,
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        make(http.Header),
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
		}
	})
	defer upstream.Close()

	proxy := NewProxyUnderTest(t, upstream.Addr())
	defer proxy.Close()

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	req, _ := http.NewRequest("GET", "http://example.com/e2-valid", nil)
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	assertStatusCode(t, resp, http.StatusOK)
	respBody, _ := io.ReadAll(resp.Body)
	if string(respBody) != body {
		t.Errorf("body: want %q, got %q", body, string(respBody))
	}
}

func TestE1_RFC9112_ResponseTEAndCLConflictRemovesCL(t *testing.T) {
	rawUpstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = rawUpstream.Close() }()

	var wg sync.WaitGroup
	wg.Go(func() {
		conn, err := rawUpstream.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		_, _ = http.ReadRequest(reader)
		resp := "HTTP/1.1 200 OK\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"Content-Length: 5\r\n" +
			"\r\n" +
			"5\r\nhello\r\n0\r\n\r\n"
		_, _ = conn.Write([]byte(resp))
	})
	t.Cleanup(wg.Wait)

	proxy := NewProxyUnderTest(t, rawUpstream.Addr().String())
	defer proxy.Close()

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	req, _ := http.NewRequest("GET", "http://example.com/e1-resp", nil)
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	assertStatusCode(t, resp, http.StatusOK)
	assertHeaderAbsent(t, resp.Header, headerContentLength)

	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello" {
		t.Errorf("body: want %q, got %q", "hello", string(body))
	}
}

func TestSanitizeHopByHop_Unit(t *testing.T) {
	tests := []struct {
		name             string
		headers          http.Header
		transferEncoding []string
		wantAbsent       []string
		wantKeep         map[string]string
	}{
		{
			name: "B1: Connection names single header",
			headers: http.Header{
				headerConnection: {"X-Hop"},
				"X-Hop":          {"val"},
				"X-Persistent":   {"val"},
			},
			wantAbsent: []string{headerConnection, "X-Hop"},
			wantKeep:   map[string]string{"X-Persistent": "val"},
		},
		{
			name: "B1: Connection names multiple comma-separated headers",
			headers: http.Header{
				headerConnection: {"X-A, X-B"},
				"X-A":            {"a"},
				"X-B":            {"b"},
			},
			wantAbsent: []string{headerConnection, "X-A", "X-B"},
		},
		{
			name: "B2: Proxy-Authorization removed",
			headers: http.Header{
				headerProxyAuthorization: {"Basic abc"},
			},
			wantAbsent: []string{headerProxyAuthorization},
		},
		{
			name: "K3: Proxy-Connection removed",
			headers: http.Header{
				headerProxyConnection: {"keep-alive"},
			},
			wantAbsent: []string{headerProxyConnection},
		},
		{
			name: "J2: Upgrade removed",
			headers: http.Header{
				headerUpgrade: {"websocket"},
			},
			wantAbsent: []string{headerUpgrade},
		},
		{
			name: "Well-known hop-by-hop: Keep-Alive, TE, Trailer",
			headers: http.Header{
				headerKeepAlive: {"timeout=5"},
				"Te":            {"trailers"},
				headerTrailer:   {"X-Checksum"},
			},
			wantAbsent: []string{headerKeepAlive, "Te", headerTrailer},
		},
		{
			name:             "E1: TE + CL conflict removes CL",
			headers:          http.Header{headerContentLength: {"100"}},
			transferEncoding: []string{"chunked"},
			wantAbsent:       []string{headerContentLength},
		},
		{
			name:     "E1: CL without TE is preserved",
			headers:  http.Header{headerContentLength: {"42"}},
			wantKeep: map[string]string{headerContentLength: "42"},
		},
		{
			name:       "empty Connection header",
			headers:    http.Header{headerConnection: {""}},
			wantAbsent: []string{headerConnection},
		},
		{
			name: "Connection names Proxy-Authorization",
			headers: http.Header{
				headerConnection:         {"Proxy-Authorization"},
				headerProxyAuthorization: {"Basic attacker"},
			},
			wantAbsent: []string{headerConnection, headerProxyAuthorization},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{
				Header:           tc.headers,
				TransferEncoding: tc.transferEncoding,
			}
			sanitizeHopByHop(req)
			for _, h := range tc.wantAbsent {
				if vals, ok := req.Header[http.CanonicalHeaderKey(h)]; ok {
					t.Errorf("header %q: want absent, got %q", h, vals)
				}
			}
			for k, v := range tc.wantKeep {
				if got := req.Header.Get(k); got != v {
					t.Errorf("header %q: want %q, got %q", k, v, got)
				}
			}
		})
	}
}

func TestValidateResponseContentLength_Unit(t *testing.T) {
	tests := []struct {
		name    string
		cl      []string
		wantErr bool
	}{
		{name: "absent", cl: nil, wantErr: false},
		{name: "valid single", cl: []string{"42"}, wantErr: false},
		{name: "valid zero", cl: []string{"0"}, wantErr: false},
		{name: "non-numeric", cl: []string{"abc"}, wantErr: true},
		{name: "negative", cl: []string{"-1"}, wantErr: true},
		{name: "floating point", cl: []string{"3.14"}, wantErr: true},
		{name: "comma-separated identical", cl: []string{"42, 42"}, wantErr: false},
		{name: "comma-separated differing", cl: []string{"42, 99"}, wantErr: true},
		{name: "multiple headers identical", cl: []string{"42", "42"}, wantErr: false},
		{name: "multiple headers differing", cl: []string{"42", "99"}, wantErr: true},
		{name: "hex value", cl: []string{"0xff"}, wantErr: true},
		{name: "empty value", cl: []string{""}, wantErr: false},
		{name: "space-padded valid", cl: []string{" 42 "}, wantErr: false},
		{name: "leading zeros equivalent", cl: []string{"042", "42"}, wantErr: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{Header: http.Header{}}
			for _, v := range tc.cl {
				resp.Header.Add(headerContentLength, v)
			}
			pe := validateResponseContentLength(resp)
			if tc.wantErr && pe == nil {
				t.Error("expected error, got nil")
			}
			if !tc.wantErr && pe != nil {
				t.Errorf("expected nil, got error: %s", pe.errorType)
			}
		})
	}
}

func TestHopByHop_EndToEndHeadersPreserved(t *testing.T) {
	upReq := proxyRoundTrip(t, http.Header{
		"Accept":          {"text/html"},
		"Authorization":   {"Bearer token123"},
		"Cache-Control":   {"no-cache"},
		headerContentType: {"application/json"},
		"X-Custom-App":    {"my-value"},
	})

	assertHeaderPresent(t, upReq.Header, "Accept", "text/html")
	assertHeaderPresent(t, upReq.Header, "Authorization", "Bearer token123")
	assertHeaderPresent(t, upReq.Header, "Cache-Control", "no-cache")
	assertHeaderPresent(t, upReq.Header, headerContentType, "application/json")
	assertHeaderPresent(t, upReq.Header, "X-Custom-App", "my-value")
}

func TestE2_RFC9112_MultipleDifferingCLInResponse(t *testing.T) {
	rawUpstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = rawUpstream.Close() }()

	var wg sync.WaitGroup
	wg.Go(func() {
		conn, err := rawUpstream.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		_, _ = http.ReadRequest(reader)
		resp := "HTTP/1.1 200 OK\r\n" +
			"Content-Length: 5\r\n" +
			"Content-Length: 10\r\n" +
			"\r\n" +
			"hello"
		_, _ = conn.Write([]byte(resp))
	})
	t.Cleanup(wg.Wait)

	proxy := NewProxyUnderTest(t, rawUpstream.Addr().String())
	defer proxy.Close()

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	req, _ := http.NewRequest("GET", "http://example.com/e2-dup", nil)
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	assertStatusCode(t, resp, http.StatusBadGateway)
	if ps := resp.Header.Get(headerProxyStatus); !strings.Contains(ps, "http_protocol_error") {
		t.Errorf("expected Proxy-Status to contain 'http_protocol_error', got %q", ps)
	}
}

func TestHopByHop_ViaHeaderStillInjected(t *testing.T) {
	upstream := NewMockUpstreamProxy(t, nil)
	defer upstream.Close()

	proxy := NewProxyUnderTest(t, upstream.Addr())
	defer proxy.Close()

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	req, _ := http.NewRequest("GET", "http://example.com/via", nil)
	req.Header.Set(headerConnection, "close")
	req.Header.Set(headerProxyConnection, "keep-alive")
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	assertStatusCode(t, resp, http.StatusOK)

	reqs := upstream.Requests()
	if len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}

	via := reqs[0].Header.Get(headerVia)
	if via == "" {
		t.Error("expected Via header in upstream request, got empty")
	}
	if !strings.Contains(via, testPseudonym) {
		t.Errorf("Via %q does not contain pseudonym %q", via, testPseudonym)
	}

	if resp.Header.Get(headerVia) == "" {
		t.Error("expected Via header in response, got empty")
	}
}

func TestHopByHop_ProxyAuthInjectedAfterSanitization(t *testing.T) {
	upstream := NewMockUpstreamProxy(t, nil)
	defer upstream.Close()

	proxy := NewProxyUnderTest(t, upstream.Addr())
	proxy.Provider.token = "spnego-test-token"
	defer proxy.Close()

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	req, _ := http.NewRequest("GET", "http://example.com/auth-inject", nil)
	req.Header.Set(headerProxyAuthorization, "Basic should-be-removed")
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	assertStatusCode(t, resp, http.StatusOK)

	reqs := upstream.Requests()
	if len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}

	assertHeaderPresent(t, reqs[0].Header, headerProxyAuthorization,
		"Negotiate "+proxy.Provider.token)
}

func TestHopByHop_ConnectionViaCannotBypassLoopDetection(t *testing.T) {
	upstream := NewMockUpstreamProxy(t, nil)
	defer upstream.Close()

	proxy := NewProxyUnderTest(t, upstream.Addr())
	defer proxy.Close()

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	req, _ := http.NewRequest("GET", "http://example.com/loop-bypass", nil)
	req.Header.Set(headerVia, "1.1 "+testPseudonym)
	req.Header.Set(headerConnection, "Via")
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	assertStatusCode(t, resp, http.StatusBadGateway)
	if ps := resp.Header.Get(headerProxyStatus); !strings.Contains(ps, "proxy_loop_detected") {
		t.Errorf("expected Proxy-Status to contain 'proxy_loop_detected', got %q", ps)
	}
}

func TestA1_RFC9110_ViaAppendedOnForwardedRequest(t *testing.T) {
	upReq := proxyRoundTrip(t, nil)

	via := upReq.Header.Get(headerVia)
	want := "1.1 " + testPseudonym
	if via != want {
		t.Errorf("Via header: want %q, got %q", want, via)
	}
}

func TestA1_RFC9110_ViaPreservesExistingEntries(t *testing.T) {
	upReq := proxyRoundTrip(t, http.Header{
		headerVia: {"1.1 other-proxy"},
	})

	via := upReq.Header.Get(headerVia)
	want := "1.1 other-proxy, 1.1 " + testPseudonym
	if via != want {
		t.Errorf("Via header: want %q, got %q", want, via)
	}
}

func TestA1_RFC9110_ViaAppendedOnResponse(t *testing.T) {
	upstream := NewMockUpstreamProxy(t, nil)
	t.Cleanup(upstream.Close)

	proxy := NewProxyUnderTest(t, upstream.Addr())
	t.Cleanup(proxy.Close)

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	req, _ := http.NewRequest("GET", "http://example.com/a1-resp", nil)
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	assertStatusCode(t, resp, http.StatusOK)

	via := resp.Header.Get(headerVia)
	want := "1.1 " + testPseudonym
	if via != want {
		t.Errorf("response Via header: want %q, got %q", want, via)
	}
}

func loopDetectionScenario(t *testing.T) (*http.Response, *ProxyUnderTest, *MockUpstreamProxy) {
	t.Helper()

	upstream := NewMockUpstreamProxy(t, nil)
	t.Cleanup(upstream.Close)

	proxy := NewProxyUnderTest(t, upstream.Addr())
	t.Cleanup(proxy.Close)

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	req, _ := http.NewRequest("GET", "http://example.com/loop-test", nil)
	req.Header.Set(headerVia, "1.1 "+testPseudonym)
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	return resp, proxy, upstream
}

func TestA2_RFC9110_LoopDetectionReturns502(t *testing.T) {
	resp, proxy, upstream := loopDetectionScenario(t)
	defer func() { _ = resp.Body.Close() }()

	assertStatusCode(t, resp, http.StatusBadGateway)

	wantPS := "spnego-proxy; error=proxy_loop_detected"
	if ps := resp.Header.Get(headerProxyStatus); ps != wantPS {
		t.Errorf("Proxy-Status: want %q, got %q", wantPS, ps)
	}

	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "spnego-proxy error: proxy_loop_detected") {
		t.Errorf("body should contain error type, got: %q", body)
	}
	if !strings.Contains(string(body), "routing loop was detected") {
		t.Errorf("body should describe loop detection, got: %q", body)
	}

	if n := len(upstream.Requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}

	if calls := proxy.Provider.calls.Load(); calls != 0 {
		t.Errorf("expected 0 token provider calls, got %d", calls)
	}
}

func TestA3_RFC9209_ProxyStatusOnLoopDetected(t *testing.T) {
	resp, _, upstream := loopDetectionScenario(t)
	defer func() { _ = resp.Body.Close() }()

	assertProxyStatus(t, resp, http.StatusBadGateway, "proxy_loop_detected")

	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "proxy_loop_detected") {
		t.Errorf("body: want mention of proxy_loop_detected, got %q", body)
	}
	if !strings.Contains(string(body), "routing loop") {
		t.Errorf("body: want description of routing loop, got %q", body)
	}

	if n := len(upstream.Requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0 (loop should be rejected)", n)
	}
}

func TestA2_RFC9110_DifferentPseudonymNotDetectedAsLoop(t *testing.T) {
	upReq := proxyRoundTrip(t, http.Header{
		headerVia: {"1.1 some-other-proxy"},
	})

	via := upReq.Header.Get(headerVia)
	want := "1.1 some-other-proxy, 1.1 " + testPseudonym
	if via != want {
		t.Errorf("Via header: want %q, got %q", want, via)
	}
}

func TestA2_RFC9110_SubstringPseudonymDetectedAsLoop(t *testing.T) {
	upstream := NewMockUpstreamProxy(t, nil)
	t.Cleanup(upstream.Close)

	proxy := NewProxyUnderTest(t, upstream.Addr())
	t.Cleanup(proxy.Close)

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	req, _ := http.NewRequest("GET", "http://example.com/a2-substr", nil)
	req.Header.Set(headerVia, "1.1 "+testPseudonym+"-extended")
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	assertStatusCode(t, resp, http.StatusBadGateway)

	if n := len(upstream.Requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
}

func TestInjectVia_EmptyHeader(t *testing.T) {
	h := make(http.Header)
	injectVia(h, "HTTP/1.1", "test-proxy")

	if got := h.Get(headerVia); got != "1.1 test-proxy" {
		t.Errorf("Via: want %q, got %q", "1.1 test-proxy", got)
	}
}

func TestInjectVia_AppendsToExisting(t *testing.T) {
	h := http.Header{headerVia: {"1.0 first-proxy"}}
	injectVia(h, "HTTP/1.1", "second-proxy")

	want := "1.0 first-proxy, 1.1 second-proxy"
	if got := h.Get(headerVia); got != want {
		t.Errorf("Via: want %q, got %q", want, got)
	}
}

func TestGenerateViaPseudonym_HasPrefix(t *testing.T) {
	p := GenerateViaPseudonym()
	if !strings.HasPrefix(p, "spnego-proxy-") {
		t.Errorf("pseudonym %q should have prefix %q", p, "spnego-proxy-")
	}
}

func TestGenerateViaPseudonym_Unique(t *testing.T) {
	seen := make(map[string]bool)
	for range 100 {
		p := GenerateViaPseudonym()
		if seen[p] {
			t.Fatalf("duplicate pseudonym after %d iterations: %s", len(seen), p)
		}
		seen[p] = true
	}
}

func TestHandleClientAppendsToExistingResponseVia(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstream.Close() }()
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		_ = req.Body.Close()
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nVia: 1.0 upstream-proxy\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"))
	}()

	provider := &stubTokenProvider{token: "tok"}
	cfg := defaultTestConfig(upstream.Addr().String(), provider)
	addr, done := acceptOneAndHandle(t, cfg)

	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	req, _ := http.NewRequest("GET", "http://example.com/", nil)
	if err := req.WriteProxy(client); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = client.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	want := "1.0 upstream-proxy, 1.1 " + testPseudonym
	if got := resp.Header.Get(headerVia); got != want {
		t.Errorf("response Via header = %q, want %q", got, want)
	}

	waitForDone(t, done)
}

func TestUnparseableUpstreamReturns502(t *testing.T) {
	garbageUpstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = garbageUpstream.Close() }()

	go func() {
		conn, err := garbageUpstream.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		_, _ = http.ReadRequest(reader)
		_, _ = conn.Write([]byte("THIS IS NOT HTTP\r\n"))
	}()

	proxy := NewProxyUnderTest(t, garbageUpstream.Addr().String())
	t.Cleanup(proxy.Close)

	raw := "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("expected 502 response, got read error: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	assertStatusCode(t, resp, http.StatusBadGateway)

	wantPS := "spnego-proxy; error=http_protocol_error"
	if got := resp.Header.Get(headerProxyStatus); got != wantPS {
		t.Errorf("Proxy-Status: want %q, got %q", wantPS, got)
	}
}

func TestHandleClientAddsViaToConnectResponse(t *testing.T) {
	const tunnelPayload = "TUNNEL-DATA-FROM-UPSTREAM"

	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstream.Close() }()
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		_ = req.Body.Close()
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		_, _ = conn.Write([]byte(tunnelPayload))
	}()

	provider := &stubTokenProvider{token: "tok"}
	cfg := defaultTestConfig(upstream.Addr().String(), provider)
	addr, done := acceptOneAndHandle(t, cfg)

	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = io.WriteString(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	if err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}

	clientReader := bufio.NewReader(client)
	resp, err := http.ReadResponse(clientReader, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	want := "1.1 " + testPseudonym
	if got := resp.Header.Get(headerVia); got != want {
		t.Errorf("response Via header = %q, want %q", got, want)
	}

	buf := make([]byte, 4096)
	n, err := clientReader.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read tunnel data: %v", err)
	}
	if got := string(buf[:n]); got != tunnelPayload {
		t.Errorf("tunnel data = %q, want %q", got, tunnelPayload)
	}

	_ = client.Close()

	waitForDone(t, done)
}
