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

const (
	badRequestBody        = "spnego-proxy error: http_request_error\n\nThe proxy could not read or parse the HTTP request.\n\nSuggested action: Verify the client is sending a well-formed HTTP request to the proxy.\n"
	badRequestProxyStatus = "spnego-proxy; error=http_request_error"
)

// TestRequestFieldNameWithWhitespaceRejected checks that whitespace in a
// request field name gets a 400 (RFC 9112 §5.1) on both routes, and that the
// request goes nowhere. net/http accepts such a name and drops the field.
func TestRequestFieldNameWithWhitespaceRejected(t *testing.T) {
	for _, field := range []string{"X-Test : v", "X-Test\t: v", "X Test: v", "Content-Length : 5", "Transfer-Encoding : chunked"} {
		for _, direct := range []bool{false, true} {
			t.Run(fmt.Sprintf("%q/direct=%v", field, direct), func(t *testing.T) {
				contacted := make(chan struct{}, 1)
				srv := startRawTCPServer(t, func(net.Conn) { contacted <- struct{}{} })
				cfg := defaultTestConfig(srv.Addr(), &stubTokenProvider{token: "test-token"})
				if direct {
					cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
				}
				addr, _, _ := startServeForTest(t, cfg, time.Second)
				client := dialRawClient(t, addr)
				if _, err := fmt.Fprintf(client, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n%s\r\n\r\n", srv.Addr(), srv.Addr(), field); err != nil {
					t.Fatalf("write request: %v", err)
				}
				assertExactProxyError(t, readAllUntilClose(t, client), http.StatusBadRequest, badRequestProxyStatus, "181", badRequestBody)
				select {
				case <-contacted:
					t.Error("the server was contacted")
				default:
				}
			})
		}
	}
}

// TestRequestFieldNameCheckKeepsConnection checks that a rejected request does
// not come from the check itself: a second, well-formed request on a kept
// connection is answered, and a malformed third one gets the 400.
func TestRequestFieldNameCheckKeepsConnection(t *testing.T) {
	addr, _ := keepAliveUpstream(t, 2, func(int, *http.Request) string {
		return "HTTP/1.1 204 No Content\r\n\r\n"
	})
	proxyAddr, _, _ := startServeForTest(t, defaultTestConfig(addr, &stubTokenProvider{token: "test-token"}), time.Second)
	client := dialRawClient(t, proxyAddr)
	br := bufio.NewReader(client)
	for range 2 {
		writeProxyGet(t, client, "example.test", "/")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		_ = resp.Body.Close()
		assertStatusCode(t, resp, http.StatusNoContent)
	}
	if _, err := io.WriteString(client, "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nX-Test : v\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_ = resp.Body.Close()
	assertStatusCode(t, resp, http.StatusBadRequest)
}
