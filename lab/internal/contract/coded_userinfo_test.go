package contract

import (
	"strings"
	"testing"
)

func TestUserInformation(t *testing.T) {
	const clean = "TRACE http://example.com/test?q=1 HTTP/1.1\r\n\r\n"
	ok := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
	echo := http234TestTraceAnswer(clean)
	refused := []byte("HTTP/1.1 400 Bad Request\r\nProxy-Status: spnego-proxy; error=http_request_error\r\nContent-Length: 0\r\n\r\n")
	for _, route := range []string{"direct", "upstream", "trace", "connect", "connect-no-port", "malformed"} {
		if err := judgeURI(route, clean, refused, nil, nil); err != nil {
			t.Fatal(err)
		}
		if route == "connect" || route == "connect-no-port" || route == "malformed" {
			if judgeURI(route, clean, refused, nil, []byte("WARN "+uriPassword)) == nil {
				t.Errorf("%s accepted a marker in the error log", route)
			}
			if judgeURI(route, clean, ok, nil, nil) == nil {
				t.Errorf("%s accepted malformed target", route)
			}
			continue
		}
		msg := &Message{Method: "GET", Target: "/test?q=1"}
		if route == "upstream" {
			msg.Target = "http://example.com" + msg.Target
		}
		answer, reqs := ok, []*Message{msg}
		if route == "trace" {
			answer, reqs = echo, nil
		}
		if err := judgeURI(route, clean, answer, reqs, nil); err != nil {
			t.Fatal(err)
		}
		if judgeURI(route, clean, answer, reqs, []byte("DEBUG "+uriPassword)) == nil {
			t.Errorf("%s accepted a log marker", route)
		}
		if route == "trace" {
			answer = http234TestTraceAnswer(strings.Replace(clean, "http://", "http://"+uriInfo+"@", 1))
		} else {
			msg.RawHead = []byte("GET http://" + uriInfo + "@example.com/ HTTP/1.1")
		}
		if judgeURI(route, clean, answer, reqs, nil) == nil {
			t.Errorf("%s accepted user information", route)
		}
	}
}
