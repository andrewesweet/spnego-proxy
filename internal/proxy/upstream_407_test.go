package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"regexp"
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

// TestUpstream407RefreshesOnlyAfterAToken checks that a 407 makes the proxy
// fetch a new service ticket only if the request carried a token. Later requests
// on a kept connection carry none, so their 407 says nothing about the ticket
// (BREAKER-16).
func TestUpstream407RefreshesOnlyAfterAToken(t *testing.T) {
	const get = "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
	for _, tc := range []struct {
		name     string
		accepted int // requests that get a 200 before the 407
		last     string
		tickets  int
	}{
		{"with a token", 0, get, 2},
		{"without a token, fast path", 1, get, 1},
		{"without a token, general path", 1, "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kdc, as := startLockoutKDC(t, 10*time.Minute)
			tgs := &asExchangeCounter{re: regexp.MustCompile(`TGS_REQ from=[^ ]+: selected enctype`)}
			kdc.Logger.SetOutput(io.MultiWriter(as, tgs))
			provider := newLockoutProvider(t, kdc, writePasswordFile(t, kdc.Principals[testKDCUser].Password, 0o600))
			// The first token of a new ticket never causes a refresh.
			if _, err := provider.GetToken(); err != nil {
				t.Fatal(err)
			}
			tokens := make(chan bool, tc.accepted+1)
			upstream := startRawTCPServer(t, func(conn net.Conn) {
				br := bufio.NewReader(conn)
				for i := 0; ; i++ {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, req.Body)
					tokens <- req.Header.Get(headerProxyAuthorization) != ""
					answer := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
					if i == tc.accepted {
						answer = upstream407WireResponse
					}
					_, _ = io.WriteString(conn, answer)
				}
			})
			addr, _, _ := startServeForTest(t, defaultTestConfig(upstream.Addr(), provider), time.Second)
			client := dialRawClient(t, addr)
			br := bufio.NewReader(client)
			for range tc.accepted {
				_, _ = io.WriteString(client, get)
				pipelineResponse(t, br, http.MethodGet, http.StatusOK, "", false)
				if !<-tokens {
					t.Fatal("the first request on a connection carries no token")
				}
			}
			_, _ = io.WriteString(client, tc.last)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway || resp.Header.Get(headerProxyStatus) != upstream407ProxyStatus {
				t.Fatalf("status %d, Proxy-Status %q", resp.StatusCode, resp.Header.Get(headerProxyStatus))
			}
			if carried := <-tokens; carried != (tc.accepted == 0) {
				t.Fatalf("the refused request carried a token: %t", carried)
			}
			// A refresh starts before the answer and runs beside it.
			provider.mu.Lock()
			flight := provider.flight
			provider.mu.Unlock()
			if flight != nil {
				<-flight.done
			}
			if got := tgs.count(); got != tc.tickets {
				t.Errorf("the KDC gave %d service tickets, want %d", got, tc.tickets)
			}
		})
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
