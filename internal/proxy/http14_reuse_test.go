package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// HTTP-14: a local error keeps the client connection only when the request was
// consumed, no response byte for it was sent, it is HTTP/1.1 without close,
// and the proxy is still serving.

var http14Routes = []struct {
	name   string
	direct bool
}{
	{"upstream", false},
	{"noproxy direct", true},
}

// http14FailOnceServer answers its first connection with failAnswer after
// reading one request (head plus any fixed-length body), and later connections
// with 200 "second". It records every request head and counts connections.
type http14FailOnceServer struct {
	addr  string
	heads chan string
	conns atomic.Int64
}

func http14HeadContentLength(head string) int64 {
	for line := range strings.SplitSeq(head, "\r\n") {
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), headerContentLength) {
			n, _ := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			return n
		}
	}
	return 0
}

func http14StartFailOnceServer(t *testing.T, failAnswer string) *http14FailOnceServer {
	t.Helper()
	s := &http14FailOnceServer{heads: make(chan string, 8)}
	srv := startRawTCPServer(t, func(conn net.Conn) {
		n := s.conns.Add(1)
		br := bufio.NewReader(conn)
		head, err := readRawHead(br)
		if err != nil {
			return
		}
		s.heads <- head
		if n == 1 {
			if length := http14HeadContentLength(head); length > 0 {
				if _, err := io.CopyN(io.Discard, br, length); err != nil {
					return
				}
			}
			_, _ = io.WriteString(conn, failAnswer)
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
	})
	s.addr = srv.Addr()
	return s
}

func http14StartProxy(t *testing.T, origin string, direct bool) (addr, authority string) {
	t.Helper()
	cfg := defaultTestConfig(origin, &stubTokenProvider{token: "test-token"})
	authority = "example.test"
	if direct {
		cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
		authority = origin
	}
	addr, _, _ = startServeForTest(t, cfg, time.Second)
	return addr, authority
}

func http14Request(method, authority, path, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s http://%s%s HTTP/1.1\r\nHost: %s\r\n", method, authority, path, authority)
	if body != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n")
	b.WriteString(body)
	return b.String()
}

func http14NextHead(t *testing.T, heads <-chan string) string {
	t.Helper()
	select {
	case head := <-heads:
		return head
	case <-time.After(rawIOTimeout):
		t.Fatal("the server received no request")
		return ""
	}
}

func http14ClosedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestHTTP14LocalErrorPipelinedReuse(t *testing.T) {
	cases := []struct {
		name, method, body string
	}{
		{"GET", http.MethodGet, ""},
		{"POST complete body", http.MethodPost, "hello"},
	}
	for _, route := range http14Routes {
		for _, tc := range cases {
			t.Run(route.name+"/"+tc.name, func(t *testing.T) {
				origin := http14StartFailOnceServer(t, "not HTTP\r\n\r\n")
				proxyAddr, authority := http14StartProxy(t, origin.addr, route.direct)
				client := dialRawClient(t, proxyAddr)

				pipeline := http14Request(tc.method, authority, "/one", tc.body) +
					http14Request(http.MethodGet, authority, "/two", "")
				if _, err := io.WriteString(client, pipeline); err != nil {
					t.Fatalf("write pipelined requests: %v", err)
				}

				br := bufio.NewReader(client)
				first, err := http.ReadResponse(br, &http.Request{Method: tc.method})
				if err != nil {
					t.Fatalf("read first response: %v", err)
				}
				firstBody, err := io.ReadAll(first.Body)
				_ = first.Body.Close()
				if err != nil {
					t.Fatalf("read first response body: %v", err)
				}
				if first.StatusCode != http.StatusBadGateway {
					t.Errorf("first status = %d, want %d", first.StatusCode, http.StatusBadGateway)
				}
				if got := first.Header.Get(headerProxyStatus); got != proxyStatusPrefix+errorTypeHTTPProtocolError {
					t.Errorf("first Proxy-Status = %q, want http_protocol_error", got)
				}
				if first.Close {
					t.Error("local error response announced a close; HTTP-14 requires reuse after a consumed request")
				}
				want := errUnparseableResponse.body()
				if route.direct {
					want = strings.ReplaceAll(want, "upstream proxy", "target")
				}
				if string(firstBody) != want {
					t.Errorf("first body = %q, want %q", firstBody, want)
				}

				second, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
				if err != nil {
					t.Fatalf("read pipelined second response: %v", err)
				}
				secondBody, err := io.ReadAll(second.Body)
				_ = second.Body.Close()
				if err != nil {
					t.Fatalf("read second response body: %v", err)
				}
				if second.StatusCode != http.StatusOK || string(secondBody) != "second" {
					t.Errorf("second response = %d %q, want 200 %q", second.StatusCode, secondBody, "second")
				}

				if got := origin.conns.Load(); got != 2 {
					t.Errorf("origin saw %d connection(s), want 2", got)
				}
				firstHead := http14NextHead(t, origin.heads)
				secondHead := http14NextHead(t, origin.heads)
				if !strings.Contains(firstHead, "/one ") {
					t.Errorf("first upstream request = %q, want /one", firstHead)
				}
				if !strings.Contains(secondHead, "/two ") || strings.Contains(secondHead, "/one") {
					t.Errorf("second upstream request = %q, want /two without bytes of the first request", secondHead)
				}
			})
		}
	}
}

func TestHTTP14PipelinedReuseAfterDialFailure(t *testing.T) {
	refused := http14ClosedAddr(t)
	cfg := defaultTestConfig(refused, &stubTokenProvider{token: "test-token"})
	proxyAddr, _, _ := startServeForTest(t, cfg, time.Second)
	client := dialRawClient(t, proxyAddr)

	pipeline := http14Request(http.MethodGet, "example.test", "/one", "") +
		http14Request(http.MethodGet, "example.test", "/two", "")
	if _, err := io.WriteString(client, pipeline); err != nil {
		t.Fatalf("write pipelined requests: %v", err)
	}

	br := bufio.NewReader(client)
	for _, path := range []string{"/one", "/two"} {
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read response for %s: %v", path, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read body for %s: %v", path, err)
		}
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("%s status = %d, want %d", path, resp.StatusCode, http.StatusBadGateway)
		}
		if got := resp.Header.Get(headerProxyStatus); got != proxyStatusPrefix+errorTypeConnectionRefused {
			t.Errorf("%s Proxy-Status = %q, want connection_refused", path, got)
		}
		if resp.Close {
			t.Errorf("%s local dial error announced a close; want reuse", path)
		}
		if want := errConnectionRefused.body(); string(body) != want {
			t.Errorf("%s body = %q, want %q", path, body, want)
		}
	}
}

func TestHTTP14HeadLocalErrorReusesConnection(t *testing.T) {
	for _, route := range http14Routes {
		t.Run(route.name, func(t *testing.T) {
			origin := http14StartFailOnceServer(t, "not HTTP\r\n\r\n")
			proxyAddr, authority := http14StartProxy(t, origin.addr, route.direct)
			client := dialRawClient(t, proxyAddr)

			pipeline := http14Request(http.MethodHead, authority, "/one", "") +
				http14Request(http.MethodGet, authority, "/two", "")
			if _, err := io.WriteString(client, pipeline); err != nil {
				t.Fatalf("write pipelined requests: %v", err)
			}

			br := bufio.NewReader(client)
			headResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodHead})
			if err != nil {
				t.Fatalf("read HEAD response: %v", err)
			}
			if headResp.StatusCode != http.StatusBadGateway {
				t.Errorf("HEAD status = %d, want %d", headResp.StatusCode, http.StatusBadGateway)
			}
			if got := headResp.Header.Get(headerProxyStatus); got != proxyStatusPrefix+errorTypeHTTPProtocolError {
				t.Errorf("HEAD Proxy-Status = %q, want http_protocol_error", got)
			}
			if headResp.Close {
				t.Error("HEAD local error announced a close; want reuse")
			}
			want := errUnparseableResponse.body()
			if route.direct {
				want = strings.ReplaceAll(want, "upstream proxy", "target")
			}
			wantLength := int64(len(want))
			if headResp.ContentLength != wantLength {
				t.Errorf("HEAD Content-Length = %d, want %d", headResp.ContentLength, wantLength)
			}
			if body, err := io.ReadAll(headResp.Body); err != nil || len(body) != 0 {
				t.Errorf("HEAD body = %q, %v; want no body", body, err)
			}
			_ = headResp.Body.Close()

			getResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatalf("read pipelined GET after HEAD error: %v", err)
			}
			getBody, err := io.ReadAll(getResp.Body)
			_ = getResp.Body.Close()
			if err != nil {
				t.Fatalf("read GET body: %v", err)
			}
			if getResp.StatusCode != http.StatusOK || string(getBody) != "second" {
				t.Errorf("GET after HEAD = %d %q, want 200 %q", getResp.StatusCode, getBody, "second")
			}

			if got := origin.conns.Load(); got != 2 {
				t.Errorf("origin saw %d connection(s), want 2", got)
			}
			firstHead := http14NextHead(t, origin.heads)
			secondHead := http14NextHead(t, origin.heads)
			if !strings.HasPrefix(firstHead, "HEAD ") || !strings.Contains(firstHead, "/one ") {
				t.Errorf("first upstream request = %q, want HEAD /one", firstHead)
			}
			if !strings.HasPrefix(secondHead, "GET ") || !strings.Contains(secondHead, "/two ") {
				t.Errorf("second upstream request = %q, want GET /two", secondHead)
			}
		})
	}
}

func TestHTTP14PriorInterimForcesClose(t *testing.T) {
	for _, route := range http14Routes {
		t.Run(route.name, func(t *testing.T) {
			var conns atomic.Int64
			heads := make(chan string, 4)
			srv := startRawTCPServer(t, func(conn net.Conn) {
				conns.Add(1)
				br := bufio.NewReader(conn)
				head, err := readRawHead(br)
				if err != nil {
					return
				}
				heads <- head
				if strings.Contains(head, "/one ") {
					_, _ = io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\n\r\n")
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
			})
			proxyAddr, authority := http14StartProxy(t, srv.Addr(), route.direct)
			client := dialRawClient(t, proxyAddr)

			pipeline := http14Request(http.MethodGet, authority, "/one", "") +
				http14Request(http.MethodGet, authority, "/two", "")
			if _, err := io.WriteString(client, pipeline); err != nil {
				t.Fatalf("write pipelined requests: %v", err)
			}

			br := bufio.NewReader(client)
			interim, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatalf("read interim response: %v", err)
			}
			_, _ = io.Copy(io.Discard, interim.Body)
			_ = interim.Body.Close()
			if interim.StatusCode != http.StatusEarlyHints {
				t.Errorf("first status = %d, want %d", interim.StatusCode, http.StatusEarlyHints)
			}

			finalResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatalf("read local error after interim: %v", err)
			}
			_, _ = io.Copy(io.Discard, finalResp.Body)
			_ = finalResp.Body.Close()
			if finalResp.StatusCode != http.StatusBadGateway {
				t.Errorf("local error status = %d, want %d", finalResp.StatusCode, http.StatusBadGateway)
			}
			if got := finalResp.Header.Get(headerProxyStatus); got != proxyStatusPrefix+errorTypeConnectionTerminated {
				t.Errorf("local error Proxy-Status = %q, want connection_terminated", got)
			}
			if !finalResp.Close {
				t.Error("local error after a relayed 1xx did not announce a close")
			}
			if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
				t.Errorf("read after close response = %v, want EOF", err)
			}

			if got := conns.Load(); got != 1 {
				t.Errorf("server saw %d connection(s), want 1 (no further request after close)", got)
			}
			head := http14NextHead(t, heads)
			if !strings.Contains(head, "/one ") {
				t.Errorf("server received %q, want /one", head)
			}
			if got := len(heads); got != 0 {
				t.Errorf("server received %d further request(s) after close", got)
			}
		})
	}
}

func TestHTTP14UnconsumedContentForcesClose(t *testing.T) {
	refused := http14ClosedAddr(t)
	cases := []struct {
		name, framing, partial string
	}{
		{"fixed length", "Content-Length: 5\r\n", "he"},
		{"chunked", "Transfer-Encoding: chunked\r\n", "5\r\nhe"},
	}
	for _, route := range http14Routes {
		for _, tc := range cases {
			t.Run(route.name+"/"+tc.name, func(t *testing.T) {
				authority := "example.test"
				cfg := defaultTestConfig(refused, &stubTokenProvider{token: "test-token"})
				if route.direct {
					cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
					authority = refused
				}
				proxyAddr, _, _ := startServeForTest(t, cfg, time.Second)
				client := dialRawClient(t, proxyAddr)

				first := "POST http://" + authority + "/one HTTP/1.1\r\nHost: " + authority + "\r\n" +
					tc.framing + "\r\n" + tc.partial
				second := http14Request(http.MethodGet, authority, "/two", "")
				if _, err := io.WriteString(client, first+second); err != nil {
					t.Fatalf("write incomplete upload and next request: %v", err)
				}

				br := bufio.NewReader(client)
				resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
				if err != nil {
					t.Fatalf("read local error response: %v", err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil {
					t.Fatalf("read local error body: %v", err)
				}
				if resp.StatusCode != http.StatusBadGateway {
					t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
				}
				if got := resp.Header.Get(headerProxyStatus); got != proxyStatusPrefix+errorTypeConnectionRefused {
					t.Errorf("Proxy-Status = %q, want connection_refused", got)
				}
				if !resp.Close {
					t.Error("local error with an unconsumed request body did not announce a close")
				}
				if len(body) == 0 {
					t.Error("local error response had no body")
				}

				rest, err := io.ReadAll(br)
				if err != nil {
					t.Fatalf("read after local error response: %v", err)
				}
				if len(rest) != 0 {
					t.Errorf("after close response read %q, want no second response", rest)
				}
			})
		}
	}
}
