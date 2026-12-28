package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
)

// TestErrorForHeadHasNoBody checks that an error answers a HEAD request with the
// header section a GET request gets, and nothing after it (RFC 9112 §6.3).
func TestErrorForHeadHasNoBody(t *testing.T) {
	bad := startRawTCPServer(t, func(conn net.Conn) {
		if _, err := readRawHead(bufio.NewReader(conn)); err == nil {
			_, _ = io.WriteString(conn, "not HTTP\r\n\r\n")
		}
	}).Addr()
	for _, extra := range []string{"", "X-Bad : v\r\n", "Via: 1.1 spnego-proxy-test\r\n"} {
		forEachRoute(t, bad, func(t *testing.T, client net.Conn, _ bool) {
			second := dialRawClient(t, client.RemoteAddr().String())
			answers := make(map[string]string)
			for method, conn := range map[string]net.Conn{"HEAD": client, "GET": second} {
				if _, err := fmt.Fprintf(conn, "%s http://%s/ HTTP/1.1\r\nHost: %s\r\n%s\r\n", method, bad, bad, extra); err != nil {
					t.Fatalf("write request: %v", err)
				}
				answers[method] = string(readOneRawResponse(t, bufio.NewReader(conn), method))
			}
			head, body, _ := strings.Cut(answers["GET"], "\r\n\r\n")
			if body == "" || !strings.Contains(head, "Proxy-Status: ") {
				t.Fatalf("GET answer = %q, want a proxy error with a body", answers["GET"])
			}
			if answers["HEAD"] != head+"\r\n\r\n" {
				t.Errorf("HEAD answer = %q, want %q", answers["HEAD"], head+"\r\n\r\n")
			}
		})
	}
}
