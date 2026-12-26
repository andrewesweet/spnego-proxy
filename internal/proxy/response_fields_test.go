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

// TestDateAddedToResponse checks RFC 9110 §6.6.1: a proxy adds Date to a
// response without one, and does not change the value a server sent.
func TestDateAddedToResponse(t *testing.T) {
	const original = "Tue, 15 Nov 1994 08:12:31 GMT"
	for _, tt := range []struct{ name, status, date string }{
		{"missing", "200 OK", ""},
		{"missing from a 304", "304 Not Modified", ""},
		{"present", "200 OK", original},
	} {
		t.Run(tt.name, func(t *testing.T) {
			field := ""
			if tt.date != "" {
				field = "Date: " + tt.date + "\r\n"
			}
			server, _ := startAnsweringServer(t, "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 "+tt.status+"\r\nContent-Length: 0\r\n"+field+"\r\n")
			forEachRoute(t, server, func(t *testing.T, client net.Conn, _ bool) {
				start := time.Now().Truncate(time.Second)
				writeProxyGet(t, client, server, "/")
				reader := bufio.NewReader(client)
				interim, err := readRawHead(reader)
				if err != nil || strings.Contains(interim, "\r\nDate:") {
					t.Errorf("interim head = %q, error %v, want no Date", interim, err)
				}
				raw, err := readRawHead(reader)
				if err != nil {
					t.Fatalf("read response: %v", err)
				}
				_, header := parseHead(t, raw)
				got := header["Date"]
				if len(got) != 1 {
					t.Fatalf("Date = %q, want one value", got)
				}
				if tt.date != "" {
					if got[0] != tt.date {
						t.Errorf("Date = %q, want %q", got[0], tt.date)
					}
					return
				}
				date, err := time.Parse(http.TimeFormat, got[0])
				if err != nil || date.Before(start) || date.After(time.Now()) {
					t.Errorf("Date = %q (error %v), want the time of receipt", got[0], err)
				}
			})
		})
	}
}

// TestUnusableServerResponse checks two responses that a server must not send
// here: a switch of protocols, which the proxy never asks for (RFC 9110 §7.8),
// and Transfer-Encoding in HTTP/1.0 (RFC 9112 §6.1). Both connections close.
func TestUnusableServerResponse(t *testing.T) {
	for _, tt := range []struct{ name, answer string }{
		{"101", "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: test\r\n\r\nmore bytes"},
		{"101 after 100", "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nUpgrade: test\r\n\r\n"},
		{"HTTP/1.0 chunked", "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			closed := make(chan struct{}, 2)
			server := startRawTCPServer(t, func(conn net.Conn) {
				reader := bufio.NewReader(conn)
				if _, err := readRawHead(reader); err != nil {
					return
				}
				if _, err := io.WriteString(conn, tt.answer); err != nil {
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
		})
	}
}
