package proxy

import (
	"io"
	"strings"
	"testing"
	"time"
)

// TestRefusedHeadHasNoBody checks that the 400 for a request that cannot be
// parsed has no body if its request line says HEAD (RFC 9110 §9.3.2), and that
// a request line that is no request still gets the text.
func TestRefusedHeadHasNoBody(t *testing.T) {
	const head = "HEAD http://example.test/ HTTP/1.1\r\n"
	for _, tt := range []struct {
		name, request string
		wantBody      bool
	}{
		{"differing lengths", head + "Host: example.test\r\nContent-Length: 5\r\nContent-Length: 7\r\n\r\n", false},
		{"field name with a space", head + "Host: example.test\r\nX Bad: v\r\n\r\n", false},
		{"field line without colon", head + "Host: example.test\r\nnonsense\r\n\r\n", false},
		{"after an empty line", "\r\n" + head + "Host: example.test\r\nContent-Length: x\r\n\r\n", false},
		{"no version", "HEAD http://example.test/\r\n\r\n", true},
		{"GET", strings.Replace(head, "HEAD", "GET", 1) + "Host: example.test\r\nContent-Length: x\r\n\r\n", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			addr, _, _ := startServeForTest(t, defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "test-token"}), time.Second)
			client := dialRawClient(t, addr)
			if _, err := io.WriteString(client, tt.request); err != nil {
				t.Fatalf("write request: %v", err)
			}
			raw := string(readAllUntilClose(t, client))
			fields, body, _ := strings.Cut(raw, "\r\n\r\n")
			if !strings.HasPrefix(fields, "HTTP/1.1 400 ") || !strings.Contains(fields, "\r\nContent-Length: 181\r\n") {
				t.Errorf("header section = %q, want the 400 with the length of its text", fields)
			}
			if (body != "") != tt.wantBody {
				t.Errorf("body = %q, want one: %t", body, tt.wantBody)
			}
		})
	}
}
