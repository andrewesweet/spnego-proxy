package proxy

// Acceptance tests for RFC 9209 Proxy-Status.

import (
	"github.com/jcmturner/gokrb5/v8/messages"

	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func assertProxyStatus(t *testing.T, resp *http.Response, wantCode int, wantErrorType string) {
	t.Helper()
	assertStatusCode(t, resp, wantCode)

	wantPS := "spnego-proxy; error=" + wantErrorType
	if got := resp.Header.Get(headerProxyStatus); got != wantPS {
		t.Errorf("Proxy-Status: want %q, got %q", wantPS, got)
	}
}

func sendRequest(t *testing.T, conn net.Conn, target string) {
	t.Helper()
	_, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: example.com\r\n\r\n", target)
	if err != nil {
		t.Fatalf("write request to proxy: %v", err)
	}
}

func TestA3_RFC9209_ProxyStatusOnProxyInternalError(t *testing.T) {
	tests := []struct {
		name             string
		providerErr      error
		configuration    bool
		rawRequest       string
		wantBodyContains []string
		wantBodyExcludes []string
	}{
		{
			name:        "generic_token_error",
			providerErr: errors.New("GSS-API error: An unsupported mechanism was requested"),
			wantBodyContains: []string{
				"proxy_internal_error",
				"failed to acquire a SPNEGO authentication token",
				"Suggested action:",
			},
		},
		{
			name:        "generic_token_error_CONNECT",
			providerErr: errors.New("GSS-API error: An unsupported mechanism was requested"),
			rawRequest:  "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
			wantBodyContains: []string{
				"proxy_internal_error",
				"failed to acquire a SPNEGO authentication token",
			},
		},
		{
			name: "circuit_breaker_open",
			providerErr: &CircuitBreakerError{authError{
				msg:   "circuit breaker open: token acquisition disabled after 3 consecutive failures",
				cause: errors.New("gobreaker: circuit breaker is open"),
			}},
			wantBodyContains: []string{
				"proxy_internal_error",
				"circuit breaker open",
				"temporarily disabled after repeated failures",
			},
			wantBodyExcludes: []string{
				"failed to acquire a SPNEGO authentication token",
			},
		},
		{
			name:             "unknown_native_cache",
			providerErr:      &CredentialError{authError{msg: "GSS-API error: check klist", cause: errCacheUnknown}},
			wantBodyContains: []string{"proxy_internal_error", "Kerberos credentials are expired or unavailable"},
		},
		{
			name:          "credential_failure",
			configuration: true,
			providerErr: &CredentialError{authError{
				msg:   "could not acquire client credential: KDC_ERR_PREAUTH_FAILED",
				cause: errors.New("KDC_ERR_PREAUTH_FAILED"),
			}},
			wantBodyContains: []string{
				"proxy_configuration_error",
				"Kerberos credentials are expired or unavailable",
				"kinit",
			},
			wantBodyExcludes: []string{
				"failed to acquire a SPNEGO authentication token",
			},
		},
		{
			name:             "negotiation_configuration",
			configuration:    true,
			providerErr:      &NegotiationError{authError{cause: messages.KRBError{ErrorCode: 7}}},
			wantBodyContains: []string{"proxy_configuration_error", "SPNEGO negotiation with the KDC failed"},
		},
		{
			name: "negotiation_failure",
			providerErr: &NegotiationError{authError{
				msg:   "could not initialize context: SPN mismatch",
				cause: errors.New("SPN mismatch"),
			}},
			wantBodyContains: []string{
				"proxy_internal_error",
				"SPNEGO negotiation with the KDC failed",
				"service principal name",
			},
			wantBodyExcludes: []string{
				"failed to acquire a SPNEGO authentication token",
				"Kerberos credentials are expired or unavailable",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upstream := NewMockUpstreamProxy(t, nil)
			t.Cleanup(upstream.Close)

			client, server := net.Pipe()
			t.Cleanup(func() { _ = client.Close() })

			provider := &stubTokenProvider{err: tc.providerErr}
			done := make(chan struct{})
			go func() {
				defer close(done)
				handleClient(server, defaultTestConfig(upstream.Addr(), provider))
			}()

			if tc.rawRequest != "" {
				_, err := fmt.Fprint(client, tc.rawRequest)
				if err != nil {
					t.Fatalf("write raw request to proxy: %v", err)
				}
			} else {
				sendRequest(t, client, "http://example.com/test")
			}

			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			t.Cleanup(func() { _ = resp.Body.Close() })

			if tc.configuration {
				assertProxyStatus(t, resp, http.StatusInternalServerError, "proxy_configuration_error")
				assertHeaderAbsent(t, resp.Header, "Retry-After")
			} else {
				assertProxyStatus(t, resp, http.StatusServiceUnavailable, "proxy_internal_error")
				if got := resp.Header.Get("Retry-After"); got != "1" {
					t.Errorf("Retry-After = %q, want 1", got)
				}
			}

			ps := resp.Header.Get(headerProxyStatus)
			if !strings.HasPrefix(ps, "spnego-proxy;") {
				t.Errorf("Proxy-Status %q: identifier must start with %q", ps, "spnego-proxy;")
			}

			body, _ := io.ReadAll(resp.Body)
			bodyStr := string(body)
			if strings.HasPrefix(tc.name, "generic_token_error") {
				const want = "spnego-proxy error: proxy_internal_error\n\nThe proxy failed to acquire a SPNEGO authentication token.\n\nSuggested action: Check Kerberos credentials. Run 'klist' to verify a valid ticket exists, or 'kinit' to obtain a new one.\n"
				if bodyStr != want || resp.ContentLength != 225 || resp.Close != (tc.rawRequest != "") || len(resp.Header.Values(headerProxyStatus)) != 1 || resp.Header.Get(headerContentType) != contentTypeTextUTF8 {
					t.Errorf("generic token failure: header=%v length=%d close=%v body=%q", resp.Header, resp.ContentLength, resp.Close, bodyStr)
				}
				assertHeaderAbsent(t, resp.Header, headerVia)
				assertHeaderAbsent(t, resp.Header, headerDate)
			}

			for _, want := range tc.wantBodyContains {
				if !strings.Contains(bodyStr, want) {
					t.Errorf("body: want substring %q, got %q", want, bodyStr)
				}
			}
			for _, exclude := range tc.wantBodyExcludes {
				if strings.Contains(bodyStr, exclude) {
					t.Errorf("body: must NOT contain %q, got %q", exclude, bodyStr)
				}
			}

			if n := len(upstream.Requests()); n != 0 {
				t.Errorf("upstream received %d requests, want 0", n)
			}

			_ = client.Close()
			waitForDone(t, done)
		})
	}
}

func TestA3_RFC9209_ProxyStatusOnMalformedRequest(t *testing.T) {
	upstream := NewMockUpstreamProxy(t, nil)
	t.Cleanup(upstream.Close)

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	provider := &stubTokenProvider{token: "tok"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleClient(server, defaultTestConfig(upstream.Addr(), provider))
	}()

	_, err := fmt.Fprint(client, "NOT-A-VALID-HTTP-REQUEST\r\n\r\n")
	if err != nil {
		t.Fatalf("write malformed data to proxy: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	assertProxyStatus(t, resp, http.StatusBadRequest, "http_request_error")

	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "http_request_error") {
		t.Errorf("body: want mention of http_request_error, got %q", body)
	}

	if n := len(upstream.Requests()); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}

	waitForDone(t, done)
}

func TestA3_RFC9209_ProxyStatusOnConnectionTerminated(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	t.Cleanup(func() { _ = server.Close() })

	// net.Pipe is synchronous, so writeHTTPError runs in a goroutine.
	done := make(chan struct{})
	go func() {
		defer close(done)
		writeHTTPError(server, nil, errConnectionTerminated)
	}()

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	assertProxyStatus(t, resp, http.StatusBadGateway, "connection_terminated")

	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "connection_terminated") {
		t.Errorf("body: want mention of connection_terminated, got %q", body)
	}
	if !strings.Contains(string(body), "upstream proxy") {
		t.Errorf("body: want description of upstream closure, got %q", body)
	}

	waitForDone(t, done)
}

// RFC 9110 §15.6.5: 504 with Proxy-Status connection_timeout on dial timeout.
func TestL2_RFC9110_GatewayTimeoutOnDialTimeout(t *testing.T) {
	// Expire the dial deadline before routing, so the result is independent
	// of whether the machine has a default route.
	const unreachable = "192.0.2.1:1"

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	provider := &stubTokenProvider{token: "tok"}
	const testDialTimeout = 50 * time.Millisecond
	cfg := defaultTestConfig(unreachable, provider)
	cfg.DialTimeout = testDialTimeout
	cfg.UpstreamTLS.Dialer = &net.Dialer{Timeout: testDialTimeout, Deadline: time.Now().Add(-time.Second)}

	done := make(chan struct{})
	go func() {
		defer close(done)
		handleClient(server, cfg)
	}()

	sendRequest(t, client, "http://example.com/timeout-test")

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	assertStatusCode(t, resp, http.StatusGatewayTimeout)

	const wantPS = "spnego-proxy; error=connection_timeout"
	if got := resp.Header.Get(headerProxyStatus); got != wantPS {
		t.Errorf("Proxy-Status: want %q, got %q", wantPS, got)
	}

	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "connection_timeout") {
		t.Errorf("body: want mention of connection_timeout, got %q", body)
	}
	if !strings.Contains(string(body), "timed out connecting to the upstream proxy") {
		t.Errorf("body: want description of timeout, got %q", body)
	}
	if !strings.Contains(string(body), "Suggested action:") {
		t.Errorf("body: want suggested action, got %q", body)
	}

	_ = client.Close()
	waitForDone(t, done)
}

// RFC 9112 §6.1: 502 with Proxy-Status connection_refused on connection failure.
func TestL1_RFC9112_BadGatewayOnConnectionRefused(t *testing.T) {
	// Bind then immediately close a listener to produce a free-then-closed
	// port. Any subsequent connection attempt will be refused by the OS.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	refusedAddr := ln.Addr().String()
	_ = ln.Close()

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	provider := &stubTokenProvider{token: "tok"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleClient(server, defaultTestConfig(refusedAddr, provider))
	}()

	sendRequest(t, client, "http://example.com/refused-test")

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	assertStatusCode(t, resp, http.StatusBadGateway)

	const wantPS = "spnego-proxy; error=connection_refused"
	if got := resp.Header.Get(headerProxyStatus); got != wantPS {
		t.Errorf("Proxy-Status: want %q, got %q", wantPS, got)
	}

	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "connection_refused") {
		t.Errorf("body: want mention of connection_refused, got %q", body)
	}

	_ = client.Close()
	waitForDone(t, done)
}

// RFC 9112 §2.1: all proxy-generated responses advertise HTTP/1.1.
func TestJ1_RFC9112_HTTP11AdvertisedInProxyGeneratedResponses(t *testing.T) {
	tests := []struct {
		name        string
		setupFunc   func(t *testing.T) string
		wantStatus  int
		dialTimeout time.Duration
	}{
		{
			name: "504 GatewayTimeout",
			setupFunc: func(_ *testing.T) string {
				// Use a literal address so no DNS lookup is needed.
				return "192.0.2.1:1"
			},
			wantStatus:  http.StatusGatewayTimeout,
			dialTimeout: 50 * time.Millisecond,
		},
		{
			name: "502 BadGateway_ConnectionRefused",
			setupFunc: func(t *testing.T) string {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen: %v", err)
				}
				addr := ln.Addr().String()
				_ = ln.Close()
				return addr
			},
			wantStatus:  http.StatusBadGateway,
			dialTimeout: 5 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upstreamAddr := tc.setupFunc(t)

			client, server := net.Pipe()
			t.Cleanup(func() { _ = client.Close() })

			provider := &stubTokenProvider{token: "tok"}
			cfg := defaultTestConfig(upstreamAddr, provider)
			cfg.DialTimeout = tc.dialTimeout
			cfg.UpstreamTLS.Dialer = &net.Dialer{Timeout: tc.dialTimeout}
			if tc.wantStatus == http.StatusGatewayTimeout {
				cfg.UpstreamTLS.Dialer.Deadline = time.Now().Add(-time.Second)
			}

			done := make(chan struct{})
			go func() {
				defer close(done)
				handleClient(server, cfg)
			}()

			sendRequest(t, client, "http://example.com/j1-test")

			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()

			if resp.Proto != "HTTP/1.1" {
				t.Errorf("response Proto: want %q, got %q", "HTTP/1.1", resp.Proto)
			}

			assertStatusCode(t, resp, tc.wantStatus)

			_ = client.Close()
			waitForDone(t, done)
		})
	}
}
