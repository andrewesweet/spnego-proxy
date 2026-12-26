package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// checkUnusableResponse checks on both routes that the server's answer becomes a
// 502 http_protocol_error and that the client and the server connection close.
func checkUnusableResponse(t *testing.T, answer string) {
	t.Helper()
	closed := make(chan struct{}, 2)
	server := startRawTCPServer(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		if _, err := readRawHead(reader); err != nil {
			return
		}
		if _, err := io.WriteString(conn, answer); err != nil {
			return
		}
		if n, _ := io.Copy(io.Discard, reader); n == 0 {
			closed <- struct{}{}
		}
	}).Addr()
	forEachRoute(t, server, func(t *testing.T, client net.Conn, _ bool) {
		if _, err := fmt.Fprintf(client, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: upgrade\r\nUpgrade: test\r\n\r\n", server, server); err != nil {
			t.Fatalf("write request: %v", err)
		}
		raw := string(readAllUntilClose(t, client))
		if i := strings.Index(raw, "HTTP/1.1 502 "); i < 0 || i > 0 && !strings.HasPrefix(raw, "HTTP/1.1 103 ") {
			t.Fatalf("answer = %q, want a 502", raw)
		}
		if !strings.Contains(raw, "\r\nProxy-Status: spnego-proxy; error=http_protocol_error\r\n") {
			t.Errorf("answer = %q, want http_protocol_error", raw)
		}
		select {
		case <-closed:
		case <-time.After(rawIOTimeout):
			t.Error("the server connection is still open or carried more bytes")
		}
	})
}
