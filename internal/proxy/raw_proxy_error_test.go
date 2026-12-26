package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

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
	if len(header) != 4 {
		t.Errorf("header = %v, want only the four fields above", header)
	}
	if body != wantBody {
		t.Errorf("body = %q, want %q", body, wantBody)
	}
}
