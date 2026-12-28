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

// TestMalformedLaterRequest checks that a malformed request gets a 400 when it
// is not the first on its connection (RFC 9112 §3.2, §6.3), and that a partial request gets 408 on timeout.
func TestMalformedLaterRequest(t *testing.T) {
	const oldPost = "POST http://HOST/ HTTP/1.0\r\nHost: HOST\r\nTransfer-Encoding: chunked\r\n"
	const post = "POST http://HOST/ HTTP/1.1\r\nHost: HOST\r\n"
	for _, tt := range []struct {
		name, request string
		halfClose     bool
		answered      bool
	}{
		{"HTTP/1.0 transfer coding", oldPost + "\r\n0\r\n\r\n", false, true},
		{"HTTP/1.0 coding and length", oldPost + "Content-Length: 0\r\n\r\n0\r\n\r\n", false, true},
		{"negative length", post + "Content-Length: -1\r\n\r\n", false, true},
		{"differing lengths", post + "Content-Length: 5\r\nContent-Length: 7\r\n\r\n", false, true},
		{"unsupported coding", post + "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", false, true},
		{"bad request line", "GET\r\n\r\n", false, true},
		{"field line without colon", post + "nonsense\r\n\r\n", false, true},
		{"nothing, then timeout", "", false, false},
		{"part of a request line, then timeout", "GET http://HO", false, false},
		{"part of a field line, then timeout", post + "Content-Le", false, false},
		{"nothing, then end of stream", "", true, false},
		{"part of a request line, then end of stream", "GET http://HO", true, false},
		{"part of a field line, then end of stream", post + "Content-Le", true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server, heads := startAnsweringServer(t, "")
			for _, route := range []string{"upstream", "direct"} {
				t.Run(route, func(t *testing.T) {
					cfg := defaultTestConfig(server, &stubTokenProvider{token: "test-token"})
					cfg.ReadTimeout = 500 * time.Millisecond
					if route == "direct" {
						cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
					}
					addr, _, _ := startServeForTest(t, cfg, time.Second)
					client := dialRawClient(t, addr)
					writeProxyGet(t, client, server, "/second")
					resp, err := http.ReadResponse(bufio.NewReader(client), nil)
					if err != nil {
						t.Fatalf("read first response: %v", err)
					}
					if _, err := io.Copy(io.Discard, resp.Body); err != nil {
						t.Fatalf("read first body: %v", err)
					}
					_ = resp.Body.Close()
					<-heads
					if _, err := io.WriteString(client, strings.ReplaceAll(tt.request, "HOST", server)); err != nil {
						t.Fatalf("write request: %v", err)
					}
					if tt.halfClose {
						if err := client.(*net.TCPConn).CloseWrite(); err != nil {
							t.Fatalf("half-close: %v", err)
						}
					}
					raw := readAllUntilClose(t, client)
					if tt.answered {
						assertExactProxyError(t, raw, http.StatusBadRequest, "spnego-proxy; error=http_request_error", fmt.Sprint(len(errHTTPRequestError.body())), errHTTPRequestError.body())
					} else if tt.request != "" && !tt.halfClose {
						assertExactProxyError(t, raw, http.StatusRequestTimeout, "spnego-proxy; error=http_request_error", fmt.Sprint(len(errHTTPRequestError.body())), errHTTPRequestError.body())
					} else if len(raw) != 0 {
						t.Errorf("answer = %q, want none", raw)
					}
					if len(heads) != 0 {
						t.Errorf("the server received %q", <-heads)
					}
				})
			}
		})
	}
}
