package proxy

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func sendThrough(t *testing.T, origin, method string, direct bool) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", startInterimProxy(t, origin, direct))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	raw := forwardRequest(direct, origin, method, "/", "HTTP/1.1", "")
	if method == http.MethodConnect {
		target := "example.com:443"
		if direct {
			target = origin
		}
		raw = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	}
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatalf("write request: %v", err)
	}
	return conn
}
