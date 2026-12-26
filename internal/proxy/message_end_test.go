package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"time"
)

// startAnsweringServer answers every request head with answer, or with a body
// "second" when the target ends in /second. It sends each head it reads on
// the channel.
func startAnsweringServer(t *testing.T, answer string) (addr string, heads <-chan string) {
	t.Helper()
	received := make(chan string, 8)
	srv := startRawTCPServer(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		for {
			head, err := readRawHead(reader)
			if err != nil {
				return
			}
			received <- head
			reply := answer
			if line, _, _ := strings.Cut(head, "\r\n"); strings.Contains(line, "/second ") {
				reply = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond"
			}
			if _, err := io.WriteString(conn, reply); err != nil {
				return
			}
		}
	})
	return srv.Addr(), received
}

// readRawHead reads up to and including the next empty line.
func readRawHead(reader *bufio.Reader) (string, error) {
	var head strings.Builder
	for {
		line, err := reader.ReadString('\n')
		head.WriteString(line)
		if err != nil || line == "\r\n" {
			return head.String(), err
		}
	}
}

// parseHead returns the start line and the fields of a message, with the names
// in canonical form and nothing hidden.
func parseHead(t *testing.T, raw string) (string, textproto.MIMEHeader) {
	t.Helper()
	reader := textproto.NewReader(bufio.NewReader(strings.NewReader(raw)))
	line, err := reader.ReadLine()
	if err != nil {
		t.Fatalf("read start line of %q: %v", raw, err)
	}
	header, err := reader.ReadMIMEHeader()
	if err != nil {
		t.Fatalf("read fields of %q: %v", raw, err)
	}
	return line, header
}

// forEachRoute runs test with a client connected to a proxy that sends
// requests for server to it as the upstream proxy, and then directly.
func forEachRoute(t *testing.T, server string, test func(t *testing.T, client net.Conn, direct bool)) {
	t.Helper()
	for _, route := range []string{"upstream", "direct"} {
		t.Run(route, func(t *testing.T) {
			cfg := defaultTestConfig(server, &stubTokenProvider{token: "test-token"})
			if route == "direct" {
				cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
			}
			addr, _, _ := startServeForTest(t, cfg, time.Second)
			test(t, dialRawClient(t, addr), route == "direct")
		})
	}
}

// TestResponseWithoutBodyEndsAtHead checks RFC 9112 §6.3 rule 1: these
// responses end at the empty line whatever framing fields they carry, so the
// next response on the client connection starts right after it.
func TestResponseWithoutBodyEndsAtHead(t *testing.T) {
	tests := []struct {
		name, method, status, framing, wantLength string
	}{
		{"HEAD with length", "HEAD", "200 OK", "Content-Length: 5\r\n", "Content-Length: 5\r\n"},
		{"HEAD chunked", "HEAD", "200 OK", "Transfer-Encoding: chunked\r\n", ""},
		{"HEAD without framing", "HEAD", "200 OK", "", ""},
		{"204", "GET", "204 No Content", "", ""},
		{"204 with length", "GET", "204 No Content", "Content-Length: 5\r\n", ""},
		{"204 chunked", "GET", "204 No Content", "Transfer-Encoding: chunked\r\n", ""},
		{"304", "GET", "304 Not Modified", "", ""},
		{"304 with length", "GET", "304 Not Modified", "Content-Length: 5\r\n", "Content-Length: 5\r\n"},
		{"304 chunked", "GET", "304 Not Modified", "Transfer-Encoding: chunked\r\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, _ := startAnsweringServer(t, "HTTP/1.1 "+tt.status+"\r\nX-Test: yes\r\n"+tt.framing+"\r\n")
			forEachRoute(t, server, func(t *testing.T, client net.Conn, _ bool) {
				reader := bufio.NewReader(client)
				if _, err := fmt.Fprintf(client, "%s http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", tt.method, server, server); err != nil {
					t.Fatalf("write request: %v", err)
				}
				head, err := readRawHead(reader)
				if err != nil {
					t.Fatalf("read head: %v (got %q)", err, head)
				}
				if !strings.HasPrefix(head, "HTTP/1.1 "+tt.status+"\r\n") || !strings.Contains(head, "X-Test: yes\r\n") {
					t.Errorf("head = %q, want status %s and X-Test", head, tt.status)
				}
				if got := strings.Contains(head, "Content-Length:"); got != (tt.wantLength != "") || !strings.Contains(head, tt.wantLength) {
					t.Errorf("head = %q, want length field %q", head, tt.wantLength)
				}
				if strings.Contains(head, "Connection: close") {
					t.Errorf("head = %q announces a close, but the connection stays open", head)
				}
				writeProxyGet(t, client, server, "/second")
				head, err = readRawHead(reader)
				if err != nil || !strings.HasPrefix(head, "HTTP/1.1 200 OK\r\n") {
					t.Fatalf("second response head = %q, error %v", head, err)
				}
				body := make([]byte, len("second"))
				if _, err := io.ReadFull(reader, body); err != nil || string(body) != "second" {
					t.Errorf("second body = %q, error %v", body, err)
				}
			})
		})
	}
}

// TestHTTP10ClientGetsNoTransferEncoding checks RFC 9112 §6.1: the body goes
// to an HTTP/1.0 client decoded and is ended by the connection.
func TestHTTP10ClientGetsNoTransferEncoding(t *testing.T) {
	const head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n"
	for _, tt := range []struct {
		name, method, answer, want string
		reset                      bool
	}{
		{"GET", "GET", head + "5\r\nhello\r\n6\r\n world\r\n0\r\nX-Sum: 1\r\n\r\n", "hello world", false},
		{"HEAD", "HEAD", head, "", false},
		{"malformed chunk", "GET", head + "5\r\nhello\r\nnot-hex\r\n", "hello", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server, _ := startAnsweringServer(t, tt.answer)
			forEachRoute(t, server, func(t *testing.T, client net.Conn, _ bool) {
				if _, err := fmt.Fprintf(client, "%s http://%s/ HTTP/1.0\r\nHost: %s\r\n\r\n", tt.method, server, server); err != nil {
					t.Fatalf("write request: %v", err)
				}
				raw, err := io.ReadAll(client)
				if tt.reset {
					// An orderly end would make the part look complete. The
					// reset may discard bytes, so they are not checked.
					if err == nil {
						t.Errorf("a truncated body ended in order: %q", raw)
					}
					return
				}
				if err != nil {
					t.Fatalf("read response: %v", err)
				}
				_, header := parseHead(t, string(raw))
				_, body, _ := strings.Cut(string(raw), "\r\n\r\n")
				if body != tt.want {
					t.Errorf("body = %q, want %q", body, tt.want)
				}
				for _, name := range []string{"Transfer-Encoding", "Trailer", "X-Sum"} {
					if got, ok := header[name]; ok {
						t.Errorf("%s = %q, want none", name, got)
					}
				}
			})
		})
	}
}

// TestEmptyPathTarget checks the form of a request target without a path
// (RFC 9110 §4.2.3, RFC 9112 §3.2.4).
func TestEmptyPathTarget(t *testing.T) {
	for _, tt := range []struct {
		method, suffix, wantUpstream, wantDirect string
	}{
		{"GET", "", "http://HOST/", "/"},
		{"GET", "?id=1", "http://HOST/?id=1", "/?id=1"},
		{"OPTIONS", "", "http://HOST", "*"},
		{"OPTIONS", "?id=1", "http://HOST?id=1", "/?id=1"},
		{"OPTIONS", "/", "http://HOST/", "/"},
	} {
		t.Run(tt.method+" "+tt.suffix, func(t *testing.T) {
			server, heads := startAnsweringServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
			forEachRoute(t, server, func(t *testing.T, client net.Conn, direct bool) {
				if _, err := fmt.Fprintf(client, "%s http://%s%s HTTP/1.1\r\nHost: %s\r\n\r\n", tt.method, server, tt.suffix, server); err != nil {
					t.Fatalf("write request: %v", err)
				}
				want := tt.wantUpstream
				if direct {
					want = tt.wantDirect
				}
				want = tt.method + " " + strings.Replace(want, "HOST", server, 1) + " HTTP/1.1\r\nHost: " + server + "\r\n"
				select {
				case head := <-heads:
					if !strings.HasPrefix(head, want) {
						t.Errorf("request = %q, want prefix %q", head, want)
					}
				case <-time.After(rawIOTimeout):
					t.Fatal("the server received no request")
				}
			})
		})
	}
}

// TestFieldsForTheClientOrServerPassUnchanged checks that the proxy does not
// act on authentication challenges, Allow or conditional requests itself.
func TestFieldsForTheClientOrServerPassUnchanged(t *testing.T) {
	conditions := []string{
		`If-Match: "a", "b"`, `If-None-Match: W/"c"`,
		"If-Modified-Since: Sat, 29 Oct 1994 19:43:31 GMT", "If-Unmodified-Since: Sat, 29 Oct 1994 19:43:31 GMT",
	}
	server, heads := startAnsweringServer(t, "HTTP/1.1 200 OK\r\nETag: W/\"c\"\r\nAllow: GET, BREW\r\n"+
		"WWW-Authenticate: Basic realm=\"a, b\", Digest nonce=\"x\"\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n")
	forEachRoute(t, server, func(t *testing.T, client net.Conn, _ bool) {
		if _, err := fmt.Fprintf(client, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n%s\r\n\r\n", server, server, strings.Join(conditions, "\r\n")); err != nil {
			t.Fatalf("write request: %v", err)
		}
		raw, err := readRawHead(bufio.NewReader(client))
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		status, header := parseHead(t, raw)
		if status != "HTTP/1.1 200 OK" {
			t.Errorf("status line = %q, want the server's 200", status)
		}
		if got, want := header["Www-Authenticate"], []string{`Basic realm="a, b", Digest nonce="x"`, "Negotiate"}; !slices.Equal(got, want) {
			t.Errorf("WWW-Authenticate = %q, want %q", got, want)
		}
		if got, want := header["Allow"], []string{"GET, BREW"}; !slices.Equal(got, want) {
			t.Errorf("Allow = %q, want %q", got, want)
		}
		head := <-heads
		for _, condition := range conditions {
			if !strings.Contains(head, "\r\n"+condition+"\r\n") {
				t.Errorf("request = %q, want field %q", head, condition)
			}
		}
	})
}
