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

// paddedHead returns a response head of exactly size octets. With rows it
// spreads them over many fields, so that no line is long.
func paddedHead(status string, rows bool, size int) string {
	head := "HTTP/1.1 " + status + "\r\n"
	if strings.HasPrefix(status, "200 OK") {
		head += "Content-Length: 2\r\n"
	}
	for i := 0; rows && len(head) < size-2048; i++ {
		head += fmt.Sprintf("X-Row-%d: %s\r\n", i, strings.Repeat("r", 1000))
	}
	const end = "\r\n\r\n"
	head += "X-Pad: "
	return head + strings.Repeat("p", size-len(head)-len(end)) + end
}

// TestResponseHeadLimit checks the limit of HTTP-17 on each kind of request.
func TestResponseHeadLimit(t *testing.T) {
	const over = maxResponseHead + 8<<10 + 1
	for _, route := range []string{"upstream", "direct", "CONNECT"} {
		status := "200 OK"
		if route == "CONNECT" {
			status = "200 Connection Established"
		}
		type limitCase struct {
			name, answer string
			served       bool
		}
		cases := []limitCase{
			// Each head has a limit of its own, and what follows counts for none.
			{"at the limit", paddedHead("103 Early Hints", false, maxResponseHead) + paddedHead(status, false, maxResponseHead) + "OK", true},
			{"many fields at the limit", paddedHead(status, true, maxResponseHead) + "OK", true},
			{"long field", paddedHead(status, false, over) + "OK", false},
			{"many fields", paddedHead(status, true, over) + "OK", false},
			{"interim", paddedHead("103 Early Hints", false, over) + paddedHead(status, false, 100) + "OK", false},
			{"unfinished line", paddedHead(status, false, over+4)[:over], false},
			{"unfinished status line", "HTTP/1.1 200 " + strings.Repeat("p", over), false},
		}
		// The server sends no more and no time limit applies, so only the octets
		// that have arrived can end the wait.
		for _, more := range []int{1, 100, 4096} {
			size := maxResponseHead + more
			for name, rows := range map[string]bool{"long field": false, "many fields": true} {
				cases = append(cases, limitCase{fmt.Sprintf("unfinished %s %d over", name, more), paddedHead(status, rows, size+4)[:size], false})
			}
		}
		for _, tc := range cases {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				dropped := make(chan struct{}, 1)
				srv := startRawTCPServer(t, func(conn net.Conn) {
					reader := bufio.NewReader(conn)
					head, err := readRawHead(reader)
					if err != nil {
						return
					}
					if strings.Contains(head, "/next ") {
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext")
						return
					}
					_, _ = io.WriteString(conn, tc.answer)
					if _, err := reader.ReadByte(); err != nil {
						dropped <- struct{}{}
					}
				})
				cfg := defaultTestConfig(srv.Addr(), &stubTokenProvider{token: "test-token"})
				if route == "direct" {
					cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
				}
				addr, _, _ := startServeForTest(t, cfg, time.Second)
				client := dialRawClient(t, addr)
				method := http.MethodGet
				if route == "CONNECT" {
					method = http.MethodConnect
					_, _ = io.WriteString(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
				} else {
					writeProxyGet(t, client, srv.Addr(), "/")
				}
				br := bufio.NewReader(client)
				resp, err := http.ReadResponse(br, &http.Request{Method: method})
				if tc.served && strings.HasPrefix(tc.answer, "HTTP/1.1 103") {
					if err != nil || resp.StatusCode != http.StatusEarlyHints || len(resp.Header.Get("X-Pad")) < maxResponseHead/2 {
						t.Fatalf("no interim response: %v, %v", resp, err)
					}
					resp, err = http.ReadResponse(br, &http.Request{Method: method})
				}
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				if tc.served {
					got := make([]byte, 2)
					var content io.Reader = resp.Body
					if route == "CONNECT" {
						content = br
					}
					if _, err := io.ReadFull(content, got); err != nil || resp.StatusCode != 200 || string(got) != "OK" || len(resp.Header.Get("X-Pad")) < 900 {
						t.Fatalf("status %d, content %q, padding of %d, %v", resp.StatusCode, got, len(resp.Header.Get("X-Pad")), err)
					}
					return
				}
				if resp.StatusCode != http.StatusBadGateway || resp.Header.Get(headerProxyStatus) != proxyStatusPrefix+errorTypeHTTPProtocolError {
					t.Fatalf("status %d, Proxy-Status %q", resp.StatusCode, resp.Header.Get(headerProxyStatus))
				}
				if _, err := io.Copy(io.Discard, resp.Body); err != nil {
					t.Fatal(err)
				}
				select {
				case <-dropped:
				case <-time.After(rawIOTimeout):
					t.Error("the server connection is still open")
				}
				if route == "CONNECT" {
					if _, err := br.ReadByte(); err != io.EOF || !resp.Close {
						t.Errorf("after a refused CONNECT: %v, announced %t", err, resp.Close)
					}
					return
				}
				writeProxyGet(t, client, srv.Addr(), "/next")
				if body, _ := pipelineResponse(t, br, method, 200, "", resp.Close); body != "next" {
					t.Errorf("next response %q", body)
				}
			})
		}
	}
}
