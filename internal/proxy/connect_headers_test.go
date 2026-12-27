package proxy

import (
	"bufio"
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestConnectAgreementHeaders(t *testing.T) {
	const fields = "Proxy-Agent: example\r\nX-Trace: first\r\nX-Trace: second\r\n" +
		"Connection: X-Local\r\nX-Local: private\r\n"
	for _, extra := range []string{"", "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n"} {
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
			err = writeConnectOK(conn, resp)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			out = conn.written.Bytes()
		}
		got, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(out)), req)
		if err != nil {
			t.Fatal(err)
		}
		_ = got.Body.Close()
		if got.Header.Get("Proxy-Agent") != "example" || strings.Join(got.Header.Values("X-Trace"), ",") != "first,second" ||
			got.Header.Get(headerVia) != "1.1 "+testPseudonym || got.Header.Get("X-Local") != "" ||
			got.Header.Get(headerContentLength) != "" || len(got.TransferEncoding) != 0 {
			t.Errorf("wrong CONNECT response fields: %v", got.Header)
		}
	}
}
