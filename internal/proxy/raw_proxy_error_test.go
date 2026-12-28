package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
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

// readOneRawResponse reads exactly one response, including its Content-Length
// body, without waiting for the connection to close. A HEAD response is read
// as its head only, because its Content-Length does not frame a body.
func readOneRawResponse(t *testing.T, br *bufio.Reader, method string) []byte {
	t.Helper()
	head, err := readRawHead(br)
	if err != nil {
		t.Fatalf("read response head: %v (got %q)", err, head)
	}
	if method == http.MethodHead {
		return []byte(head)
	}
	_, header, _ := parseRawHTTPResponse(t, []byte(head))
	length := header.Get(headerContentLength)
	n, err := strconv.Atoi(length)
	if err != nil || n < 0 {
		t.Fatalf("response Content-Length %q: %v", length, err)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		t.Fatalf("read response body of %d octet(s): %v", n, err)
	}
	return append([]byte(head), body...)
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
	assertExactProxyErrorWithClose(t, raw, true, wantStatus, wantProxyStatus, wantContentLength, wantBody)
}

func assertExactProxyErrorKeepOpen(t *testing.T, raw []byte, wantStatus int, wantProxyStatus, wantContentLength, wantBody string) {
	t.Helper()
	assertExactProxyErrorWithClose(t, raw, false, wantStatus, wantProxyStatus, wantContentLength, wantBody)
}

func assertExactProxyErrorWithClose(t *testing.T, raw []byte, wantClose bool, wantStatus int, wantProxyStatus, wantContentLength, wantBody string) {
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
	if wantClose {
		if got := header.Get(headerConnection); got != connectionClose {
			t.Errorf("Connection = %q, want %q", got, connectionClose)
		}
		if len(header) != 4 {
			t.Errorf("header = %v, want only the four fields above", header)
		}
	} else {
		if vals, ok := header[headerConnection]; ok {
			t.Errorf("Connection = %q, want absent", vals)
		}
		if len(header) != 3 {
			t.Errorf("header = %v, want only Content-Type, Proxy-Status and Content-Length", header)
		}
	}
	if got := header.Get(headerContentLength); got != wantContentLength {
		t.Errorf("Content-Length = %q, want %q", got, wantContentLength)
	}
	if body != wantBody {
		t.Errorf("body = %q, want %q", body, wantBody)
	}
}
