package contract

import (
	"strings"
	"testing"
)

func TestOctetVerdicts(t *testing.T) {
	const own = "HTTP/1.1 400 Bad Request\r\nProxy-Status: spnego-proxy; error=http_request_error\r\n"
	const (
		ok      = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
		refused = own + "Connection: close\r\nContent-Length: 181\r\n\r\n" + malformedBody
		empty   = own + "Connection: close\r\nContent-Length: 0\r\n\r\n"
		open    = own + "Content-Length: 181\r\n\r\n" + malformedBody
		other   = "HTTP/1.1 400 Bad Request\r\nProxy-Status: other; error=http_request_error\r\nConnection: close\r\nContent-Length: 181\r\n\r\n" + malformedBody
	)
	got := func(target string) []*Message {
		return []*Message{{Method: "GET", Target: target, Fields: []HeaderField{{"Host", "h"}}}}
	}
	for _, tc := range []struct {
		name, route, form, path, raw string
		reqs                         []*Message
		right                        bool
	}{
		{"unchanged", "direct", "absolute", "/a%", ok, got("/a%"), true},
		{"absolute form at the origin", "direct", "absolute", "/a%", ok, got("http://h/a%"), false},
		{"refused", "direct", "absolute", "/a%", refused, nil, false},
		{"origin form kept", "upstream", "origin", "/a%", ok, got("/a%"), true},
		{"origin form made absolute", "upstream", "origin", "/a%", ok, got("http://h/a%"), true},
		{"host in capitals", "upstream", "absolute", "/a%", ok, got("HTTP://H/a%"), true},
		{"path in capitals", "upstream", "absolute", "/a%", ok, got("http://h/A%"), false},
		{"absolute form lost", "upstream", "absolute", "/a%", ok, got("/a%"), false},
		{"sent twice", "direct", "origin", "/a", ok, append(got("/a"), got("/a")...), false},
		{"answered locally", "direct", "origin", "/a", ok, nil, false},
		{"fragment unchanged", "direct", "origin", "/a#f", ok, got("/a#f"), true},
		{"fragment refused", "direct", "origin", "/a#f", refused, nil, true},
		{"fragment refused after forwarding", "direct", "origin", "/a#f", refused, got("/a#f"), false},
		{"fragment refused by the server", "direct", "origin", "/a#f", other, nil, false},
		{"fragment refused without content", "direct", "origin", "/a#f", empty, nil, false},
		{"fragment refused without close", "direct", "origin", "/a#f", open, nil, false},
	} {
		o := octetTry{route: tc.route, form: tc.form, method: "GET", host: "h", path: tc.path, raw: []byte(tc.raw), reqs: tc.reqs}
		if err := o.check(); (err == nil) != tc.right {
			t.Errorf("%s: got %v", tc.name, err)
		}
	}
	const head = "TRACE /a% HTTP/1.1\r\nHost: h\r\nMax-Forwards: 0\r\nConnection: close\r\n\r\n"
	good := string(http234TestTraceAnswer(head))
	for raw, right := range map[string]bool{
		good:       true,
		good + "x": false,
		strings.Replace(good, "message/http", "text/plain", 1):               false,
		strings.Replace(good, "Connection: close\r\n", "", 1):                false,
		string(http234TestTraceAnswer(strings.Replace(head, "%", "%25", 1))): false,
	} {
		o := octetTry{route: "trace", form: "origin", method: "TRACE", host: "h", path: "/a%", sent: head, raw: []byte(raw)}
		if err := o.check(); (err == nil) != right {
			t.Errorf("echo %q: got %v", raw, err)
		}
	}
	// Go's Unicode whitespace includes U+0085 and U+00A0; HTTP does not.
	if _, target, _, err := parseRequestLine("GET /a\u0085b\u00a0c HTTP/1.1"); err != nil || target != "/a\u0085b\u00a0c" {
		t.Errorf("split a target at octets above 0x7F: %q, %v", target, err)
	}
	for _, line := range []string{"GET /a b HTTP/1.1", "GET\t/a HTTP/1.1", "GET  HTTP/1.1", "GET /a\tb HTTP/1.1"} {
		if _, _, _, err := parseRequestLine(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}
