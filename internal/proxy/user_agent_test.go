package proxy

import (
	"bufio"
	"io"
	"net"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestUserAgentNotInvented checks that a request without User-Agent is
// forwarded without one, and that the client's own value is kept.
func TestUserAgentNotInvented(t *testing.T) {
	for _, route := range []string{"upstream", "direct", "CONNECT"} {
		for _, agent := range []string{"", "test-agent/1.0"} {
			t.Run(route+"/"+agent, func(t *testing.T) {
				type request struct {
					line   string
					agents []string
				}
				got := make(chan request, 1)
				srv := startRawTCPServer(t, func(conn net.Conn) {
					tp := textproto.NewReader(bufio.NewReader(conn))
					line, err := tp.ReadLine()
					if err != nil {
						return
					}
					header, err := tp.ReadMIMEHeader()
					if err != nil {
						return
					}
					got <- request{line, header["User-Agent"]}
				})
				cfg := defaultTestConfig(srv.Addr(), &stubTokenProvider{token: "test-token"})
				if route == "direct" {
					cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
				}
				addr, _, _ := startServeForTest(t, cfg, time.Second)
				client := dialRawClient(t, addr)
				line := "GET http://" + srv.Addr() + "/ HTTP/1.1\r\nHost: " + srv.Addr() + "\r\n"
				if route == "CONNECT" {
					line = "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n"
				}
				var want []string
				if agent != "" {
					line += "User-Agent: " + agent + "\r\n"
					want = []string{agent}
				}
				if route != "CONNECT" && agent == "" {
					writeProxyGet(t, client, srv.Addr(), "/")
				} else if _, err := io.WriteString(client, line+"\r\n"); err != nil {
					t.Fatalf("write request: %v", err)
				}
				select {
				case req := <-got:
					if !slices.Equal(req.agents, want) {
						t.Errorf("User-Agent = %q, want %q", req.agents, want)
					}
					if direct := strings.HasPrefix(req.line, "GET / "); direct != (route == "direct") {
						t.Errorf("request line = %q on route %s", req.line, route)
					}
				case <-time.After(rawIOTimeout):
					t.Fatal("the server received no request")
				}
			})
		}
	}
}
