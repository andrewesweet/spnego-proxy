package proxy

import (
	"io"
	"net"
	"strings"
	"testing"
)

// TestResponseCarriesOwnVersion checks RFC 9112 §2.3: a proxy sends its own HTTP
// version in a message it forwards, while Via names the version it received.
func TestResponseCarriesOwnVersion(t *testing.T) {
	for name, framing := range map[string]string{
		"length":              "Content-Length: 5\r\n",
		"length, kept open":   "Connection: keep-alive\r\nContent-Length: 5\r\n",
		"ended by connection": "",
	} {
		t.Run(name, func(t *testing.T) {
			server := startRawTCPServer(t, func(conn net.Conn) {
				buf := make([]byte, 4096)
				if _, err := conn.Read(buf); err == nil {
					_, _ = io.WriteString(conn, "HTTP/1.0 200 OK\r\n"+framing+"\r\nhello")
				}
			}).Addr()
			forEachRoute(t, server, func(t *testing.T, client net.Conn, _ bool) {
				writeProxyGet(t, client, server, "/")
				if err := client.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatalf("half-close: %v", err)
				}
				raw, err := io.ReadAll(client)
				if err != nil {
					t.Fatalf("read response: %v", err)
				}
				head, body, _ := strings.Cut(string(raw), "\r\n\r\n")
				if !strings.HasPrefix(head, "HTTP/1.1 200 OK\r\n") || !strings.Contains(head, "\r\nVia: HTTP/1.0 ") && !strings.Contains(head, "\r\nVia: 1.0 ") {
					t.Errorf("head = %q, want version 1.1 and 1.0 in Via", head)
				}
				if body != "hello" || strings.Contains(head, "Transfer-Encoding") {
					t.Errorf("head = %q, body = %q, want an unchanged body", head, body)
				}
			})
		})
	}
}
