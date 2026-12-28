package proxy

import (
	"bufio"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	responseLostBody        = "spnego-proxy error: connection_terminated\n\nThe connection to the upstream proxy was lost while relaying the request.\n\nSuggested action: The upstream proxy may have closed the connection unexpectedly. Retry the request.\n"
	responseLostProxyStatus = "spnego-proxy; error=connection_terminated"
)

// TestResponseLostBeforeFirstByte checks that a server that closes or resets
// the connection instead of answering is reported as a lost connection, and not
// as a malformed response.
func TestResponseLostBeforeFirstByte(t *testing.T) {
	for _, reset := range []bool{false, true} {
		for _, route := range []string{"via upstream", "direct noproxy", "CONNECT"} {
			name := route + "/close"
			if reset {
				name = route + "/reset"
			}
			t.Run(name, func(t *testing.T) {
				srv := startRawTCPServer(t, func(conn net.Conn) {
					if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
						return
					}
					if reset {
						_ = conn.(*net.TCPConn).SetLinger(0)
					}
					_ = conn.Close()
				})
				cfg := defaultTestConfig(srv.Addr(), &stubTokenProvider{token: "test-token"})
				host := "example.test"
				if route == "direct noproxy" {
					cfg.Upstream = "127.0.0.1:1"
					cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
					host = srv.Addr()
				}
				addr, _, _ := startServeForTest(t, cfg, time.Second)
				client := dialRawClient(t, addr)
				if route == "CONNECT" {
					writeProxyConnect(t, client, "example.test:443")
					assertExactProxyError(t, readAllUntilClose(t, client), http.StatusBadGateway, responseLostProxyStatus, "219", responseLostBody)
					return
				}
				writeProxyGet(t, client, host, "/")
				want := responseLostBody
				if route == "direct noproxy" {
					want = strings.ReplaceAll(want, "upstream proxy", "target")
				}
				assertExactProxyErrorKeepOpen(t, readOneRawResponse(t, bufio.NewReader(client), http.MethodGet), http.StatusBadGateway, responseLostProxyStatus, strconv.Itoa(len(want)), want)
			})
		}
	}
}
