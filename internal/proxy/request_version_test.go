package proxy

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestRequestVersionOtherThanHTTP1Rejected checks that an HTTP/2 preface, which
// net/http parses, gets a 400 and is not forwarded.
func TestRequestVersionOtherThanHTTP1Rejected(t *testing.T) {
	for _, head := range []string{
		"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"GET http://example.test/ HTTP/2.0\r\nHost: example.test\r\n\r\n",
	} {
		t.Run(strings.Fields(head)[0], func(t *testing.T) {
			provider := &stubTokenProvider{token: "test-token"}
			addr, _, _ := startServeForTest(t, defaultTestConfig("127.0.0.1:1", provider), time.Second)
			client := dialRawClient(t, addr)
			if _, err := io.WriteString(client, head); err != nil {
				t.Fatalf("write request: %v", err)
			}
			_ = client.(*net.TCPConn).CloseWrite()
			assertExactProxyError(t, readAllUntilClose(t, client), http.StatusBadRequest, badRequestProxyStatus, "181", badRequestBody)
			if got := provider.calls.Load(); got != 0 {
				t.Errorf("GetToken called %d time(s), want 0", got)
			}
		})
	}
}
