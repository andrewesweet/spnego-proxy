package proxy

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestE2E6_MalformedResponseIs502OnBothRoutes verifies that a response the
// proxy must not relay becomes a 502 with its reason, on the -noproxy direct
// route as on the upstream route.
func TestE2E6_MalformedResponseIs502OnBothRoutes(t *testing.T) {
	tests := []struct{ name, wire, wantBody string }{
		{"not HTTP", "THIS IS NOT HTTP\r\n", errUnparseableResponse.body()},
		{"invalid Content-Length", "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nbody", errInvalidContentLength.body()},
		{"differing Content-Length", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nbody", errInvalidContentLength.body()},
		{"space inside a name", "HTTP/1.1 200 OK\r\nX Evil: v\r\nContent-Length: 9\r\n\r\nstalls", errMalformedResponseHeader.body()},
		{"control octet", "HTTP/1.1 200 OK\r\nX-Evil: a\x07b\r\nContent-Length: 0\r\n\r\n", errMalformedResponseHeader.body()},
	}
	for _, tc := range tests {
		for _, path := range interimPaths {
			t.Run(tc.name+"/"+path.name, func(t *testing.T) {
				origin := startRawInterimOrigin(t, "", func(*http.Request) string { return tc.wire })
				conn := sendThrough(t, origin, http.MethodGet, path.direct)
				br := bufio.NewReader(conn)
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatalf("read response: %v", err)
				}
				defer func() { _ = resp.Body.Close() }()
				assertProxyStatus(t, resp, http.StatusBadGateway, errorTypeHTTPProtocolError)
				want := tc.wantBody
				if path.direct && tc.name == "not HTTP" {
					want = strings.ReplaceAll(want, "upstream proxy", "target")
				}
				if body, err := io.ReadAll(resp.Body); err != nil || string(body) != want {
					t.Errorf("body = %q, %v; want %q", body, err, want)
				}
				if resp.Close {
					t.Error("the local error announced a close; a complete request must keep the connection reusable under HTTP-14")
				}
			})
		}
	}
}

// TestC6_WhitespaceBeforeResponseColonRemoved verifies that whitespace between
// a response field name and its colon is removed (RFC 9112 §5.1), and that the
// fields that frame the body and the connection take effect despite it.
func TestC6_WhitespaceBeforeResponseColonRemoved(t *testing.T) {
	tests := []struct{ name, fields, body string }{
		{"Content-Length", "Content-Type : text/plain\r\nContent-Length \t: 5\r\n", "hello"},
		{"Transfer-Encoding", "Content-Type\t: text/plain\r\nTransfer-Encoding : chunked\r\n", "5\r\nhello\r\n0\r\n\r\n"},
		{"Connection", "Content-Type : text/plain\r\nConnection : X-Hop\r\nX-Hop: v\r\nContent-Length: 5\r\n", "hello"},
	}
	for _, tc := range tests {
		for _, path := range interimPaths {
			t.Run(tc.name+"/"+path.name, func(t *testing.T) {
				origin := startRawInterimOrigin(t, "", func(*http.Request) string {
					return "HTTP/1.1 200 OK\r\n" + tc.fields + "\r\n" + tc.body
				})
				conn := sendThrough(t, origin, http.MethodGet, path.direct)
				msgs := readThroughFinal(t, conn, bufio.NewReader(conn))
				msg := msgs[len(msgs)-1]
				if msg.statusCode != http.StatusOK || msg.body != "hello" {
					t.Errorf("client read status %d and body %q, want 200 and %q", msg.statusCode, msg.body, "hello")
				}
				assertHeaderPresent(t, msg.header, headerContentType, "text/plain")
				assertHeaderAbsent(t, msg.header, "X-Hop")
				for name := range msg.header {
					if strings.ContainsAny(name, " \t") {
						t.Errorf("client received field name %q", name)
					}
				}
			})
		}
	}
}
