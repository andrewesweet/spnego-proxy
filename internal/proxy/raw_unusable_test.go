package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// startsWithRelayedInterim reports whether answer begins with a 1xx response
// other than 101 that the proxy relays to the client before the local error.
func startsWithRelayedInterim(answer string) bool {
	line, _, _ := strings.Cut(answer, "\r\n")
	status, ok := strings.CutPrefix(line, "HTTP/1.1 ")
	if !ok {
		return false
	}
	code, _, _ := strings.Cut(status, " ")
	n, err := strconv.Atoi(code)
	return err == nil && n >= 100 && n < 200 && n != 101
}

// checkUnusableResponse checks on both routes that the server's answer becomes a
// 502 http_protocol_error, that the server connection closes, and that the
// client connection is kept open or closed as HTTP-14 decides.
func checkUnusableResponse(t *testing.T, answer string) {
	t.Helper()
	wantClose := startsWithRelayedInterim(answer)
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
		var raw string
		if wantClose {
			raw = string(readAllUntilClose(t, client))
		} else {
			raw = string(readOneRawResponse(t, bufio.NewReader(client), "GET"))
		}
		if i := strings.Index(raw, "HTTP/1.1 502 "); i < 0 || i > 0 && !startsWithRelayedInterim(raw) {
			t.Fatalf("answer = %q, want a 502", raw)
		}
		if !strings.Contains(raw, "\r\nProxy-Status: spnego-proxy; error=http_protocol_error\r\n") {
			t.Errorf("answer = %q, want http_protocol_error", raw)
		}
		if wantClose {
			if !strings.Contains(strings.ToLower(raw), "\r\nconnection: close\r\n") {
				t.Errorf("answer = %q, want Connection: close after a prior interim response", raw)
			}
		} else if strings.Contains(strings.ToLower(raw), "\r\nconnection:") {
			t.Errorf("answer = %q, want no Connection field when reusing the connection", raw)
		}
		select {
		case <-closed:
		case <-time.After(rawIOTimeout):
			t.Error("the server connection is still open or carried more bytes")
		}
	})
}
