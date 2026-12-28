package proxy

import (
	"bufio"
	"bytes"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"testing"
)

func TestConnectAgreementHeaders(t *testing.T) {
	const fields = "Proxy-Agent: example\r\nX-Trace: first\r\nX-Trace: second\r\n" +
		"Connection: X-Local\r\nX-Local: private\r\n"
	const date = "Sun, 06 Nov 1994 08:49:37 GMT"
	for _, extra := range []string{"", "Date: " + date + "\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n" +
		"Trailer: X-Trailer\r\nProxy-Authenticate: Negotiate\r\nProxy-Authentication-Info: ignored\r\n" +
		"Connection: X-Other, keep-alive\r\nX-Other: private\r\nKeep-Alive: timeout=5\r\n" +
		"Upgrade: example\r\nTE: trailers\r\nProxy-Connection: keep-alive\r\n"} {
		wire := "HTTP/1.1 200 OK\r\n" + fields + extra + "\r\n"
		req := &http.Request{Method: http.MethodConnect}
		out, ok := appendFastConnectReply(nil, []byte(wire), testPseudonym)
		if !ok {
			resp, err := readUpstreamResponse(newHeadReader(strings.NewReader(wire)), req, testPseudonym)
			if err != nil {
				t.Fatal(err)
			}
			conn := &gatedConn{started: make(chan struct{}), release: make(chan struct{})}
			close(conn.release)
			_, err = conn.Write(connectOK(resp))
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			out = conn.written.Bytes()
		}
		// Inspect the wire fields before net/http processes any framing.
		r := textproto.NewReader(bufio.NewReader(bytes.NewReader(out)))
		status, err := r.ReadLine()
		if err != nil || status != "HTTP/1.1 200 OK" {
			t.Fatalf("CONNECT status %q, error %v", status, err)
		}
		got, err := r.ReadMIMEHeader()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := http.ParseTime(got.Get(headerDate)); err != nil {
			t.Errorf("missing or invalid CONNECT Date: %v", err)
		}
		if extra != "" && got.Get(headerDate) != date {
			t.Errorf("changed CONNECT Date: %v", got.Values(headerDate))
		}
		if len(got) != 4 || got.Get("Proxy-Agent") != "example" ||
			!slices.Equal(got.Values("X-Trace"), []string{"first", "second"}) ||
			!slices.Equal(got.Values(headerVia), []string{"1.1 " + testPseudonym}) {
			t.Errorf("wrong CONNECT response fields: %v", got)
		}
	}
}
