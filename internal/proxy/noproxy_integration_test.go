package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func startDirectTarget(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startDirectTarget: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				resp := &http.Response{
					StatusCode:    http.StatusOK,
					Proto:         "HTTP/1.1",
					ProtoMajor:    1,
					ProtoMinor:    1,
					Header:        http.Header{"X-Direct": {"true"}},
					Body:          http.NoBody,
					ContentLength: 0,
					Request:       req,
				}
				_ = resp.Write(conn)
			}()
		}
	}()
	return l.Addr().String()
}

func TestNoProxyHTTPBypassGoesToTarget(t *testing.T) {
	targetAddr := startDirectTarget(t)

	upstream := NewMockUpstreamProxy(t, nil)
	t.Cleanup(upstream.Close)

	proxy := NewProxyUnderTest(t, upstream.Addr())
	t.Cleanup(proxy.Close)

	proxy.SetNoProxy(NewNoProxyMatcher("127.0.0.1"))

	client, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", proxy.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	rawReq := fmt.Sprintf("GET http://%s/test HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	if _, err := io.WriteString(client, rawReq); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	assertStatusCode(t, resp, http.StatusOK)

	assertHeaderPresent(t, resp.Header, "X-Direct", "true")

	via := resp.Header.Get(headerVia)
	if via == "" {
		t.Error("expected Via header in response, got empty")
	} else if !strings.Contains(via, testPseudonym) {
		t.Errorf("Via header %q does not contain pseudonym %q", via, testPseudonym)
	}

	if n := len(upstream.Requests()); n != 0 {
		t.Errorf("upstream received %d request(s), want 0", n)
	}

	if calls := proxy.Provider.calls.Load(); calls != 0 {
		t.Errorf("token provider called %d time(s), want 0", calls)
	}
}

func TestNoProxyNonMatchGoesUpstream(t *testing.T) {
	recorded := proxyRoundTrip(t, nil, func(p *ProxyUnderTest) {
		p.SetNoProxy(NewNoProxyMatcher("*.internal.corp"))
	})

	assertHeaderPresent(t, recorded.Header, headerProxyAuthorization, "Negotiate test-token")
}

func TestNoProxyHTTPRequestInOriginForm(t *testing.T) {
	capturedURI := make(chan string, 1)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })

	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			capturedURI <- ""
			return
		}
		capturedURI <- req.RequestURI

		resp := &http.Response{
			StatusCode:    http.StatusOK,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"X-Direct": {"true"}},
			Body:          http.NoBody,
			ContentLength: 0,
			Request:       req,
		}
		_ = resp.Write(conn)
	}()

	targetAddr := l.Addr().String()

	upstream := NewMockUpstreamProxy(t, nil)
	t.Cleanup(upstream.Close)

	proxy := NewProxyUnderTest(t, upstream.Addr())
	t.Cleanup(proxy.Close)
	proxy.SetNoProxy(NewNoProxyMatcher("127.0.0.1"))

	client, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", proxy.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	rawReq := fmt.Sprintf("GET http://%s/some/path?q=1 HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	if _, err := io.WriteString(client, rawReq); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	assertStatusCode(t, resp, http.StatusOK)

	var uri string
	select {
	case uri = <-capturedURI:
	case <-t.Context().Done():
		t.Fatal("target did not receive request before test timeout")
	}

	if strings.HasPrefix(uri, "http://") {
		t.Errorf("target received request in absolute form %q; want origin form", uri)
	}
	if uri != "/some/path?q=1" {
		t.Errorf("target RequestURI = %q, want %q", uri, "/some/path?q=1")
	}
}

func startEchoServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startEchoServer: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return l.Addr().String()
}

func TestNoProxyCONNECTBypassEstablishesDirectTunnel(t *testing.T) {
	echoAddr := startEchoServer(t)

	upstream := NewMockUpstreamProxy(t, nil)
	t.Cleanup(upstream.Close)

	proxy := NewProxyUnderTest(t, upstream.Addr())
	t.Cleanup(proxy.Close)

	proxy.SetConnectPorts([]string{ConnectPortWildcard})
	proxy.SetNoProxy(NewNoProxyMatcher("127.0.0.1"))

	client, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", proxy.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	connectMsg := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr)
	if _, err := io.WriteString(client, connectMsg); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}

	br := bufio.NewReader(client)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	assertStatusCode(t, resp, http.StatusOK)

	via := resp.Header.Get(headerVia)
	if via == "" {
		t.Error("expected Via header in CONNECT 200 response, got empty")
	} else if !strings.Contains(via, testPseudonym) {
		t.Errorf("Via header %q does not contain pseudonym %q", via, testPseudonym)
	}

	// Content-Length and Connection: close make Bun/undici close before the TLS handshake.
	assertHeaderAbsent(t, resp.Header, headerContentLength)
	assertHeaderAbsent(t, resp.Header, headerConnection)

	const payload = "hello-direct-tunnel"
	if _, err := io.WriteString(client, payload); err != nil {
		t.Fatalf("write tunnel payload: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read tunnel echo: %v", err)
	}
	if string(buf) != payload {
		t.Errorf("tunnel echo: want %q, got %q", payload, string(buf))
	}

	if n := len(upstream.Requests()); n != 0 {
		t.Errorf("upstream received %d request(s), want 0", n)
	}

	if calls := proxy.Provider.calls.Load(); calls != 0 {
		t.Errorf("token provider called %d time(s), want 0", calls)
	}
}

func TestNoProxyEnvVarIntegration(t *testing.T) {
	t.Run("flag overrides NO_PROXY env", func(t *testing.T) {
		t.Setenv("NO_PROXY", "env-value.com")
		t.Setenv("no_proxy", "lower-env-value.com")

		patterns := ResolveNoProxy("flag-value.com")
		m := NewNoProxyMatcher(patterns)

		if matched, _ := m.Match("flag-value.com"); !matched {
			t.Error("flag-value.com should be matched when flag takes precedence")
		}
		if matched, _ := m.Match("env-value.com"); matched {
			t.Error("env-value.com should not be matched when flag overrides env")
		}
		if matched, _ := m.Match("lower-env-value.com"); matched {
			t.Error("lower-env-value.com should not be matched when flag overrides env")
		}
	})

	t.Run("NO_PROXY used when flag empty", func(t *testing.T) {
		t.Setenv("NO_PROXY", "no-proxy-host.com")
		t.Setenv("no_proxy", "lower-no-proxy-host.com")

		patterns := ResolveNoProxy("")
		m := NewNoProxyMatcher(patterns)

		if matched, _ := m.Match("no-proxy-host.com"); !matched {
			t.Error("no-proxy-host.com should be matched via NO_PROXY env")
		}
		if matched, _ := m.Match("lower-no-proxy-host.com"); matched {
			t.Error("lower-no-proxy-host.com should not be matched when NO_PROXY is set")
		}
	})

	t.Run("no_proxy fallback when NO_PROXY empty", func(t *testing.T) {
		t.Setenv("NO_PROXY", "")
		t.Setenv("no_proxy", "fallback-host.com")

		patterns := ResolveNoProxy("")
		m := NewNoProxyMatcher(patterns)

		if matched, _ := m.Match("fallback-host.com"); !matched {
			t.Error("fallback-host.com should be matched via no_proxy fallback")
		}
	})

	t.Run("empty flag and empty envs matches nothing", func(t *testing.T) {
		t.Setenv("NO_PROXY", "")
		t.Setenv("no_proxy", "")

		patterns := ResolveNoProxy("")
		m := NewNoProxyMatcher(patterns)

		for _, host := range []string{"example.com", "127.0.0.1", "anything.internal"} {
			if matched, _ := m.Match(host); matched {
				t.Errorf("host %q should not match when all sources are empty", host)
			}
		}
	})
}
