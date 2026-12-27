package proxy

import (
	"bufio"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// TestB1_ResponseHopByHopRemoved verifies that hop-by-hop response fields stop
// at the proxy (RFC 9110 §7.6.1) in final and interim responses on both
// routes, and in a refused CONNECT, while end-to-end fields pass.
func TestB1_ResponseHopByHopRemoved(t *testing.T) {
	const fields = "Connection: X-Hop, keep-alive\r\n" +
		"connection: X-Other\r\n" +
		"X-Hop: secret\r\n" +
		"X-Other: secret\r\n" +
		"Keep-Alive: timeout=5\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"Upgrade: websocket\r\n" +
		"TE: trailers\r\n" +
		"X-End: kept\r\n"
	const interim = "HTTP/1.1 103 Early Hints\r\n" + fields + "\r\n"

	tests := []struct {
		name, method, status string
		direct               bool
	}{
		{"upstream", http.MethodGet, "200 OK", false},
		{"noproxy direct", http.MethodGet, "200 OK", true},
		{"refused CONNECT", http.MethodConnect, "403 Forbidden", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			origin := startRawInterimOrigin(t, interim, func(*http.Request) string {
				return "HTTP/1.1 " + tc.status + "\r\n" + fields + "Content-Length: 2\r\n\r\nok"
			})
			conn := sendThrough(t, origin, tc.method, tc.direct)
			msgs := readThroughFinal(t, conn, bufio.NewReader(conn))
			if len(msgs) != 2 {
				t.Fatalf("client read %d responses, want an interim and a final one", len(msgs))
			}
			for _, msg := range msgs {
				for _, name := range []string{
					headerConnection, "X-Hop", "X-Other", headerKeepAlive,
					headerProxyConnection, headerUpgrade, headerTE,
				} {
					assertHeaderAbsent(t, msg.header, name)
				}
				assertHeaderPresent(t, msg.header, "X-End", "kept")
			}
			if got := strconv.Itoa(msgs[1].statusCode); !strings.HasPrefix(tc.status, got) {
				t.Errorf("final status = %s, want %s", got, tc.status)
			}
			if msgs[1].body != "ok" {
				t.Errorf("body = %q, want %q", msgs[1].body, "ok")
			}
		})
	}
}

// TestB1_ResponseConnectionCloseStillSignalled verifies that removing the
// upstream's Connection field keeps its close signal: the proxy sends its own.
func TestB1_ResponseConnectionCloseStillSignalled(t *testing.T) {
	for _, path := range interimPaths {
		t.Run(path.name, func(t *testing.T) {
			origin := startRawInterimOrigin(t, "", func(*http.Request) string {
				return "HTTP/1.1 200 OK\r\nConnection: close, X-Hop\r\nX-Hop: secret\r\nContent-Length: 0\r\n\r\n"
			})
			// Read raw bytes: net/http hides Connection: close from its callers.
			got, err := io.ReadAll(sendThrough(t, origin, http.MethodGet, path.direct))
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			if !strings.Contains(string(got), "\r\nConnection: close\r\n") || strings.Contains(string(got), "X-Hop") {
				t.Errorf("response = %q, want Connection: close and no X-Hop", got)
			}
		})
	}
}

// net/http exposes the declaration before the body and fills the trailer
// map again at EOF. Neither point may leak a connection option.
func TestResponseHopByHopTrailers(t *testing.T) {
	for _, path := range interimPaths {
		t.Run(path.name, func(t *testing.T) {
			origin := startRawInterimOrigin(t, "", func(*http.Request) string {
				return "HTTP/1.1 200 OK\r\nConnection: close, x-Hop\r\nConnection: X-Late\r\n" +
					"Transfer-Encoding: chunked\r\nTrailer: X-Hop, X-End\r\n\r\n" +
					"2\r\nok\r\n0\r\nX-Hop: hidden\r\nX-Late: hidden\r\nX-End: kept\r\n\r\n"
			})
			wire, err := io.ReadAll(sendThrough(t, origin, http.MethodGet, path.direct))
			if err != nil {
				t.Fatal(err)
			}
			text := strings.ToLower(string(wire))
			if strings.Contains(text, "x-hop") || strings.Contains(text, "x-late") || strings.Contains(text, "hidden") ||
				!strings.Contains(text, "\r\ntrailer: x-end\r\n") || !strings.HasSuffix(text, "\r\n2\r\nok\r\n0\r\nx-end: kept\r\n\r\n") {
				t.Errorf("want the body and only the end-to-end trailer, got %q", wire)
			}
		})
	}
}
