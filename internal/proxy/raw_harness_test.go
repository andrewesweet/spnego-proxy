package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// rawIOTimeout bounds each exchange in tests built on rawTCPServer.
const rawIOTimeout = 5 * time.Second

// rawTCPServer accepts connections on a dynamic loopback port and runs handle
// for each accepted connection. Cleanup closes the listener and every active
// connection before waiting for the handlers.
type rawTCPServer struct {
	ln    net.Listener
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
}

func startRawTCPServer(t *testing.T, handle func(net.Conn)) *rawTCPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw server: %v", err)
	}
	s := &rawTCPServer{ln: ln, conns: make(map[net.Conn]struct{})}
	s.wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns[conn] = struct{}{}
			s.mu.Unlock()
			s.wg.Go(func() {
				defer func() {
					_ = conn.Close()
					s.mu.Lock()
					delete(s.conns, conn)
					s.mu.Unlock()
				}()
				handle(conn)
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		for conn := range s.conns {
			_ = conn.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return s
}

func (s *rawTCPServer) Addr() string { return s.ln.Addr().String() }

func dialRawClient(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, rawIOTimeout)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(rawIOTimeout)); err != nil {
		t.Fatalf("set client deadline: %v", err)
	}
	return conn
}

func writeProxyGet(t *testing.T, w io.Writer, host, path string) {
	t.Helper()
	if _, err := fmt.Fprintf(w, "GET http://%s%s HTTP/1.1\r\nHost: %s\r\n\r\n", host, path, host); err != nil {
		t.Fatalf("write request: %v", err)
	}
}

func writeProxyConnect(t *testing.T, w io.Writer, target string) {
	t.Helper()
	if _, err := fmt.Fprintf(w, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
}

func readAllUntilClose(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(rawIOTimeout)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read response until close: %v", err)
	}
	return raw
}

func parseRawHTTPResponse(t *testing.T, raw []byte) (string, http.Header, string) {
	t.Helper()
	head, body, ok := strings.Cut(string(raw), "\r\n\r\n")
	if !ok {
		t.Fatalf("response has no header terminator: %q", raw)
	}
	lines := strings.Split(head, "\r\n")
	header := make(http.Header)
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("malformed header line %q in %q", line, raw)
		}
		header.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	return lines[0], header, body
}

func assertExactProxyError(t *testing.T, raw []byte, wantStatus int, wantProxyStatus, wantContentLength, wantBody string) {
	t.Helper()
	statusLine, header, body := parseRawHTTPResponse(t, raw)
	wantStatusLine := fmt.Sprintf("HTTP/1.1 %d %s", wantStatus, http.StatusText(wantStatus))
	if statusLine != wantStatusLine {
		t.Errorf("status line = %q, want %q", statusLine, wantStatusLine)
	}
	if got := header.Get(headerProxyStatus); got != wantProxyStatus {
		t.Errorf("Proxy-Status = %q, want %q", got, wantProxyStatus)
	}
	if got := header.Get(headerContentType); got != contentTypeTextUTF8 {
		t.Errorf("Content-Type = %q, want %q", got, contentTypeTextUTF8)
	}
	if got := header.Get(headerConnection); got != connectionClose {
		t.Errorf("Connection = %q, want %q", got, connectionClose)
	}
	if got := header.Get(headerContentLength); got != wantContentLength {
		t.Errorf("Content-Length = %q, want %q", got, wantContentLength)
	}
	assertHeaderAbsent(t, header, headerProxyAuthenticate)
	if body != wantBody {
		t.Errorf("body = %q, want %q", body, wantBody)
	}
}
