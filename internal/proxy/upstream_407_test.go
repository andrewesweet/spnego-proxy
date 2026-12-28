package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

const (
	upstream407WireResponse = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 6\r\n\r\ndenied"
	upstream407Body         = "spnego-proxy error: proxy_internal_error\n\nThe upstream proxy rejected this proxy's Kerberos authentication.\n\nSuggested action: Check that this account may use the upstream proxy and that -spn names its Kerberos service. The upstream answered 407.\n"
	upstream407ProxyStatus  = "spnego-proxy; error=proxy_internal_error; received-status=407"
)

// start407Server starts an upstream that answers every request with the
// contract's 407 response and counts requests across all connections.
func start407Server(t *testing.T, requests *atomic.Int64) *rawTCPServer {
	t.Helper()
	return startRawTCPServer(t, func(conn net.Conn) {
		_ = conn.SetReadDeadline(time.Now().Add(rawIOTimeout))
		br := bufio.NewReader(conn)
		for {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			requests.Add(1)
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
			if _, err := io.WriteString(conn, upstream407WireResponse); err != nil {
				return
			}
		}
	})
}

func assertUpstream407Response(t *testing.T, raw []byte, closeConn bool) {
	t.Helper()
	if closeConn {
		assertExactProxyError(t, raw, http.StatusBadGateway, upstream407ProxyStatus, "247", upstream407Body)
	} else {
		assertExactProxyErrorKeepOpen(t, raw, http.StatusBadGateway, upstream407ProxyStatus, "247", upstream407Body)
	}
}

// TestUpstream407Get checks that an upstream 407, which rejects this proxy's
// own credentials, reaches the client as a 502, is not retried, and leaves a
// complete HTTP/1.1 GET connection reusable under HTTP-14.
func TestUpstream407Get(t *testing.T) {
	var requests atomic.Int64
	upstream := start407Server(t, &requests)
	provider := &stubTokenProvider{token: "test-token"}
	cfg := defaultTestConfig(upstream.Addr(), provider)
	addr, _, _ := startServeForTest(t, cfg, time.Second)
	client := dialRawClient(t, addr)

	writeProxyGet(t, client, "example.com", "/")
	assertUpstream407Response(t, readOneRawResponse(t, bufio.NewReader(client), http.MethodGet), false)
	if got := requests.Load(); got != 1 {
		t.Errorf("upstream received %d request(s), want 1 (no retry)", got)
	}
	if got := provider.calls.Load(); got != 1 {
		t.Errorf("GetToken called %d time(s), want 1", got)
	}
}

// TestUpstream407Connect requires one retry, then a local 502.
func TestUpstream407Connect(t *testing.T) {
	var requests atomic.Int64
	upstream := start407Server(t, &requests)
	provider := &stubTokenProvider{token: "test-token"}
	cfg := defaultTestConfig(upstream.Addr(), provider)
	addr, _, _ := startServeForTest(t, cfg, time.Second)
	client := dialRawClient(t, addr)

	writeProxyConnect(t, client, "example.com:443")
	assertUpstream407Response(t, readAllUntilClose(t, client), true)
	if got := requests.Load(); got != 2 {
		t.Errorf("upstream received %d request(s), want 2 (one retry)", got)
	}
	if got := provider.calls.Load(); got != 2 {
		t.Errorf("GetToken called %d time(s), want 2", got)
	}
}

// TestUpstream407DirectOriginRelayed checks that a 407 from a direct
// -noproxy origin is relayed as 407, because that origin never saw the proxy's
// credentials.
func TestUpstream407DirectOriginRelayed(t *testing.T) {
	type originRequest struct {
		proxyAuthorization string
	}
	seen := make(chan originRequest, 1)
	origin := startRawTCPServer(t, func(conn net.Conn) {
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
		seen <- originRequest{proxyAuthorization: req.Header.Get(headerProxyAuthorization)}
		_, _ = io.WriteString(conn, upstream407WireResponse)
	})
	provider := &stubTokenProvider{token: "test-token"}
	cfg := defaultTestConfig("127.0.0.1:1", provider)
	cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
	addr, _, _ := startServeForTest(t, cfg, time.Second)
	client := dialRawClient(t, addr)

	writeProxyGet(t, client, origin.Addr(), "/")
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, bodyErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assertStatusCode(t, resp, http.StatusProxyAuthRequired)
	if bodyErr != nil {
		t.Fatalf("read body: %v", bodyErr)
	}
	if string(body) != "denied" {
		t.Errorf("body = %q, want %q", body, "denied")
	}
	assertHeaderAbsent(t, resp.Header, headerProxyAuthenticate)
	if got := resp.Header.Get(headerProxyStatus); got != "" {
		t.Errorf("Proxy-Status = %q, want absent for a direct origin 407", got)
	}
	select {
	case req := <-seen:
		if req.proxyAuthorization != "" {
			t.Errorf("direct origin saw Proxy-Authorization %q, want none", req.proxyAuthorization)
		}
	case <-time.After(rawIOTimeout):
		t.Fatal("direct origin did not receive the request within 5s")
	}
	if got := provider.calls.Load(); got != 0 {
		t.Errorf("GetToken called %d time(s) on the direct path, want 0", got)
	}
}

// BREAKER-16. Only a request that carried the token says something about the
// service ticket. The later requests of a connection carry none, so a 407 to one
// of them must not fetch a new ticket.
func TestUpstream407RefreshesOnlyForAToken(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers []string // to the requests of the connection
		field   string   // in the last request
		general bool
		refresh bool
	}{
		{name: "with the token", answers: []string{upstream407WireResponse}, refresh: true},
		{name: "without a token", answers: []string{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", upstream407WireResponse}},
		{name: "without a token, general path", answers: []string{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", upstream407WireResponse}, general: true},
		{name: "a token of the client", answers: []string{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", upstream407WireResponse}, field: "Proxy-Authorization: Negotiate YQ==\r\n"},
		{name: "a token of the client, general path", answers: []string{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", upstream407WireResponse}, field: "Proxy-Authorization: Negotiate YQ==\r\n", general: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kdc, _ := startLockoutKDC(t, 0)
			p := newLockoutProvider(t, kdc, writePasswordFile(t, kdc.Principals[testKDCUser].Password, 0o600))
			if _, err := p.GetToken(); err != nil { // so no request waits for a ticket
				t.Fatal(err)
			}
			tokens := make(chan bool, len(tc.answers))
			upstream := startRawTCPServer(t, func(conn net.Conn) {
				br := bufio.NewReader(conn)
				for _, answer := range tc.answers {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					tokens <- req.Header.Get("Proxy-Authorization") != ""
					_, _ = io.WriteString(conn, answer)
				}
				_, _ = br.ReadByte()
			})
			cfg := defaultTestConfig(upstream.Addr(), p)
			cfg.Forwarding.XForwardedForEnabled = tc.general
			addr, _, _ := startServeForTest(t, cfg, time.Second)
			client := dialRawClient(t, addr)
			br := bufio.NewReader(client)
			for i := range tc.answers {
				last, want := i == len(tc.answers)-1, http.StatusOK
				field := ""
				if last {
					field, want = tc.field, http.StatusBadGateway
				}
				_, _ = io.WriteString(client, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"+field+"\r\n")
				resp, err := http.ReadResponse(br, nil)
				if err != nil || resp.StatusCode != want {
					t.Fatalf("request %d: %v, %v, want %d", i+1, resp, err, want)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if token := <-tokens; token != (i == 0) {
					t.Fatalf("request %d carried a token: %t", i+1, token)
				}
			}
			// A refresh begins before the client gets its answer.
			p.mu.Lock()
			refresh := p.flight != nil || p.service.generation != 1
			p.mu.Unlock()
			if refresh != tc.refresh {
				t.Errorf("a new service ticket is on its way: %t, want %t", refresh, tc.refresh)
			}
		})
	}
}
