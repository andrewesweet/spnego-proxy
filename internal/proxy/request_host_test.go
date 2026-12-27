package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestHostFieldRequired checks RFC 9112 §3.2: the proxy answers a request
// without exactly one valid Host field with 400 and forwards nothing.
func TestHostFieldRequired(t *testing.T) {
	for _, tt := range []struct {
		name, version, host string
		forwarded           bool
	}{
		{"valid", "HTTP/1.1", "Host: HOST\r\n", true},
		{"valid folded", "HTTP/1.1", "hOsT:\r\n HOST\r\n", true},
		{"missing", "HTTP/1.1", "", false},
		{"missing in HTTP/1.0", "HTTP/1.0", "", true},
		{"twice", "HTTP/1.1", "Host: HOST\r\nHost: HOST\r\n", false},
		{"twice in HTTP/1.0", "HTTP/1.0", "Host: HOST\r\nhost: HOST\r\n", false},
		{"invalid", "HTTP/1.1", "Host: exa mple.com\r\n", false},
		{"invalid in HTTP/1.0", "HTTP/1.0", "Host: exa mple.com\r\n", false},
	} {
		for _, method := range []string{"GET", "CONNECT"} {
			for _, second := range []bool{false, true} {
				if second && tt.version == "HTTP/1.0" {
					continue
				}
				t.Run(fmt.Sprintf("%s/%s/second=%t", tt.name, method, second), func(t *testing.T) {
					server, heads := startAnsweringServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
					forEachRoute(t, server, func(t *testing.T, client net.Conn, direct bool) {
						if second {
							writeProxyGet(t, client, server, "/first")
							<-heads
							if _, err := readRawHead(bufio.NewReader(client)); err != nil {
								t.Fatalf("read first response: %v", err)
							}
						}
						target := server
						if method == http.MethodGet {
							target = "http://" + server + "/"
						}
						head := fmt.Sprintf("%s %s %s\r\n%s\r\n", method, target, tt.version, strings.ReplaceAll(tt.host, "HOST", server))
						if _, err := io.WriteString(client, head); err != nil {
							t.Fatalf("write request: %v", err)
						}
						if tt.forwarded {
							if method == http.MethodConnect && direct {
								return // no request reaches the target of a tunnel
							}
							select {
							case <-heads:
							case <-time.After(rawIOTimeout):
								t.Fatal("the request was not forwarded")
							}
							return
						}
						raw := readAllUntilClose(t, client)
						assertExactProxyError(t, raw, http.StatusBadRequest, "spnego-proxy; error=http_request_error", fmt.Sprint(len(errHTTPRequestError.body())), errHTTPRequestError.body())
						select {
						case got := <-heads:
							t.Errorf("the server received %q", got)
						default:
						}
					})
				})
			}
		}
	}
}

// TestOriginFormNeedsHost checks that a request that names no host at all is
// refused in HTTP/1.0 too.
func TestOriginFormNeedsHost(t *testing.T) {
	server, heads := startAnsweringServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	for _, request := range []string{"GET / HTTP/1.0\r\n\r\n", "GET / HTTP/1.1\r\nHost:\r\n\r\n"} {
		forEachRoute(t, server, func(t *testing.T, client net.Conn, _ bool) {
			if _, err := io.WriteString(client, request); err != nil {
				t.Fatalf("write request: %v", err)
			}
			raw := readAllUntilClose(t, client)
			assertExactProxyError(t, raw, http.StatusBadRequest, "spnego-proxy; error=http_request_error", fmt.Sprint(len(errHTTPRequestError.body())), errHTTPRequestError.body())
			if len(heads) != 0 {
				t.Errorf("the server received %q", <-heads)
			}
		})
	}
}

func TestIsValidHost(t *testing.T) {
	for host, want := range map[string]bool{
		"":                       true, // RFC 9112 §3.2 allows it for a target without authority
		"example.com":            true,
		"example.com:80":         true,
		"example.com:":           true,
		"under_score.example":    true,
		"xn--bcher-kva.example":  true,
		"b%C3%BCcher.example":    true,
		"192.0.2.1:8080":         true,
		"[2001:db8::1]":          true,
		"[2001:db8::1]:443":      true,
		"[fe80::1%25eth0]:443":   true,
		"exa mple.com":           false,
		"exa\tmple.com":          false,
		"example.com, other.com": false, // two values
		"example.com/path":       false,
		"user@example.com":       false,
		"example.com?x":          false,
		"example.com#x":          false,
		"example.com:80a":        false,
		"example.com:80:80":      false,
		"example.com:-1":         false,
		"2001:db8::1":            false,
		"[2001:db8::1":           false,
		"[2001:db8::1]443":       false,
		"[example.com]":          false,
		"[192.0.2.1]":            false,
		"[]":                     false,
		"[fe80::1%25]":           false,
		"[fe80::1%25a b]":        false,
		"[fe80::1%a b]":          false,
		"100%.example":           false,
		"100%zz.example":         false,
		"b\u00fccher.example":    false,
		"nul\x00.example":        false,
	} {
		if got := isValidHost(host); got != want {
			t.Errorf("isValidHost(%q) = %t, want %t", host, got, want)
		}
	}
}
