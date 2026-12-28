package proxy

import (
	"io"
	"strings"
	"testing"
)

func TestRequestTargetLogs(t *testing.T) {
	const host = "Example.test:443"
	const user = "testname:testpass@"
	const path = "/a%2fb/@segment?@value"
	for _, tc := range []struct {
		name, line, want string
		status           int
	}{
		{"upstream CONNECT", "CONNECT " + host + " HTTP/1.1", "host=" + host, 200},
		{"CONNECT warning", "CONNECT " + user + host + " HTTP/1.1", "target=" + host, 400},
		{"CONNECT missing port", "CONNECT " + user + "Example.test HTTP/1.1", "target=Example.test", 400},
		{"CONNECT with slashes", "CONNECT //" + user + host + " HTTP/1.1", "target=" + host, 400},
		{"CONNECT embedded at", "CONNECT testname:t@estpass@" + host + " HTTP/1.1", "target=" + host, 400},
		{"CONNECT trailing at", "CONNECT " + host + "/@path HTTP/1.1", "target=path", 400},
		{"CONNECT slash before at", "CONNECT testname:12/rest@" + host + " HTTP/1.1", "target=" + host, 400},
		{"CONNECT slash before colon", "CONNECT testname/x:rest@" + host + " HTTP/1.1", "target=" + host, 400},
		{"CONNECT query before at", "CONNECT testname?x:rest@" + host + " HTTP/1.1", "target=" + host, 400},
		{"upstream GET", "GET HtTp://" + user + host + path + " HTTP/1.1", "uri=HtTp://" + host + path, 200},
		{"GET embedded at", "GET http://testname:t@estpass@" + host + "?@value HTTP/1.1", "uri=http://" + host + "?@value", 200},
		{"no user information", "GET http://" + host + path + " HTTP/1.1", "uri=http://" + host + path, 200},
		{"origin form", "GET //path" + path + " HTTP/1.1", "uri=//path" + path, 200},
		{"invalid port", "GET http://" + user + "Example.test:bad/ HTTP/1.1", `error="invalid request target"`, 400},
		{"invalid URL", "GET http://" + user + host + "/a\x01b HTTP/1.1", `error="invalid request target"`, 400},
		{"missing version", "GET http://" + host + "/plain", `error="malformed request"`, 400},
		{"invalid request line", "GET http://" + user + host, "failed to read request", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureSlog(t)
			resp, _ := proxyRawRoundTrip(t, tc.line+"\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != tc.status {
				t.Errorf("status %d, want %d", resp.StatusCode, tc.status)
			}
			out := logs.String()
			if tc.status == 400 && strings.HasPrefix(tc.line, "CONNECT ") && !strings.Contains(out, "level=WARN") {
				t.Error("missing CONNECT warning")
			}
			if strings.Contains(out, "testname") || strings.Contains(out, "testpass") {
				t.Error("log contains user information")
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("missing diagnostic %q", tc.want)
			}
		})
	}
}

func TestInvalidRequestTargetForms(t *testing.T) {
	for _, method := range []string{"GET", "TRACE", "OPTIONS"} {
		for _, target := range []string{"http:u:marker@host/", "u:marker@host", "http:///u:marker@host/", "http:/path", "http:opaque", "http://", "http://:8080/", "*"} {
			if method == "OPTIONS" && target == "*" {
				continue
			}
			t.Run(method+" "+target, func(t *testing.T) {
				logs := captureSlog(t)
				resp, requests := proxyRawRoundTrip(t, method+" "+target+" HTTP/1.1\r\nHost: example.test\r\nMax-Forwards: 0\r\nConnection: close\r\n\r\n")
				defer func() { _ = resp.Body.Close() }()
				body, err := io.ReadAll(resp.Body)
				if err != nil || string(body) != badRequestBody || resp.StatusCode != 400 || resp.Header.Get("Proxy-Status") != badRequestProxyStatus || len(requests) != 0 {
					t.Errorf("want generic 400, got %d, forwarded %d, read error %v", resp.StatusCode, len(requests), err)
				}
				if strings.Contains(logs.String(), "marker") {
					t.Error("invalid target appeared in log")
				}
			})
		}
	}
}
