package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// TestEmptyLineBeforeRequest checks RFC 9112 §2.2: a server ignores an empty
// line where it expects a request line, on a new connection and between two
// requests. Old clients send one after a body.
func TestEmptyLineBeforeRequest(t *testing.T) {
	server, _ := startAnsweringServer(t, "")
	for _, route := range []string{"upstream", "direct"} {
		t.Run(route, func(t *testing.T) {
			cfg := defaultTestConfig(server, &stubTokenProvider{token: "test-token"})
			cfg.ReadTimeout = 500 * time.Millisecond
			if route == "direct" {
				cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
			}
			addr, _, _ := startServeForTest(t, cfg, time.Second)
			client := dialRawClient(t, addr)
			reader := bufio.NewReader(client)
			for i := range 2 {
				if _, err := io.WriteString(client, "\r\n"); err != nil {
					t.Fatalf("write empty line: %v", err)
				}
				writeProxyGet(t, client, server, "/second")
				resp, err := http.ReadResponse(reader, nil)
				if err != nil {
					t.Fatalf("read response %d: %v", i, err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != http.StatusOK || string(body) != "second" {
					t.Fatalf("response %d = %s %q, error %v", i, resp.Status, body, err)
				}
			}
			// An empty line alone is no request, so the timeout stays silent.
			if _, err := io.WriteString(client, "\r\n"); err != nil {
				t.Fatalf("write empty line: %v", err)
			}
			if rest, err := io.ReadAll(reader); err != nil || len(rest) != 0 {
				t.Errorf("after an empty line = %q, error %v, want a close without an answer", rest, err)
			}
		})
	}
}

// TestEmptyLineOnlyConnection checks that a new connection that sends an empty
// line and nothing else still gets the 400 of a request that did not arrive in
// time, and that one that ends there gets no answer.
func TestEmptyLineOnlyConnection(t *testing.T) {
	cfg := defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "test-token"})
	cfg.ReadTimeout = 300 * time.Millisecond
	addr, _, _ := startServeForTest(t, cfg, time.Second)
	for _, halfClose := range []bool{false, true} {
		client := dialRawClient(t, addr)
		if _, err := io.WriteString(client, "\r\n"); err != nil {
			t.Fatalf("write empty line: %v", err)
		}
		if halfClose {
			if err := client.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatalf("half-close: %v", err)
			}
		}
		raw := readAllUntilClose(t, client)
		if halfClose {
			if len(raw) != 0 {
				t.Errorf("answer = %q, want none", raw)
			}
			continue
		}
		assertExactProxyError(t, raw, http.StatusBadRequest, "spnego-proxy; error=http_request_error", fmt.Sprint(len(errHTTPRequestError.body())), errHTTPRequestError.body())
	}
}
