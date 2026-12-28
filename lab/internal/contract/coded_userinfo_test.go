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
		invalid := strings.HasPrefix(route, "connect") || route == "malformed"
		if err := judgeURI(route, clean, refused, nil, nil); (err == nil) != invalid {
			t.Errorf("%s: 400 got %v, want acceptance only for invalid targets", route, err)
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

func TestSuppliedAuthorization(t *testing.T) {
	for _, tc := range []struct {
		supplied bool
		values   []string
		ok       bool
	}{
		{false, nil, true}, {true, []string{sampleAuthorization}, true}, {false, []string{"added"}, false}, {true, nil, false}, {true, []string{"changed"}, false}, {true, []string{sampleAuthorization, sampleAuthorization}, false},
	} {
		r := new(Message)
		for _, v := range tc.values {
			r.Fields = append(r.Fields, HeaderField{"Authorization", v})
		}
		if (checkSuppliedAuth(r, tc.supplied) == nil) != tc.ok {
			t.Errorf("wrong result for %v", tc)
		}
	}
}

func TestTargetForm(t *testing.T) {
	bad := []byte("HTTP/1.1 400 Bad Request\r\nProxy-Status: spnego-proxy; error=http_request_error\r\nContent-Length: 0\r\n\r\n")
	ok := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	check := func(target string, raw, logs []byte, rs []*Message) error {
		return checkTarget(target, "example.com", false, raw, logs, rs)
	}
	path := "//" + uriInfo + "@host/"
	reqs := []*Message{{Method: "GET", Target: "http://example.com" + path, Fields: []HeaderField{{"Host", "example.com"}}}}
	if check(path, ok, nil, reqs) != nil || check(path[1:], ok, nil, reqs) == nil {
		t.Error("path comparison")
	}
	if checkTarget(path, "example.com", true, ok, nil, reqs) == nil {
		t.Error("absolute form on direct route")
	}
	reqs[0].Target = path
	if checkTarget(path, "example.com", true, ok, nil, reqs) != nil || check(path, ok, nil, reqs) != nil {
		t.Error("origin path lost")
	}
	reqs[0].Fields[0].Value = "host"
	if check(path, ok, nil, reqs) == nil {
		t.Error("authority taken from path")
	}
	if check("http:/path", bad, nil, nil) != nil || check("*", ok, nil, nil) == nil || check("*", bad, nil, reqs) == nil || check("http:/path", bad, []byte("http:/path"), nil) == nil {
		t.Error("invalid target comparison")
	}
}

func TestTraceKeepsEmptyPath(t *testing.T) {
	const clean = "TRACE http://example.com?q HTTP/1.1\r\n\r\n"
	if err := judgeURI("trace", clean, http234TestTraceAnswer(clean), nil, nil); err != nil {
		t.Fatal(err)
	}
	if judgeURI("trace", clean, http234TestTraceAnswer(strings.Replace(clean, "?", "/?", 1)), nil, nil) == nil {
		t.Error("accepted an echo that gained a slash")
	}
}
