package proxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// oddPaths holds what net/http or net/url refuses, encodes or tidies up.
func oddPaths() []string {
	high := make([]byte, 0, 128)
	for c := 0x80; c <= 0xff; c++ {
		high = append(high, byte(c))
	}
	const printable = "\"<>[\\]^`{|}"
	return []string{
		"/%", "/a%2", "/%zz?q=100%", "/%41%7e%2F%2f?%41+%20",
		"/a" + printable + "b?" + printable, "/" + string(high) + "?" + string(high), "/a\u0085b\u00a0c\u2028d\u3000",
		"/a/./b/../c", "/../a", "//a//b///?q=//b", "//host.example/a", "/?", "/a?", "/a?b?c", "/a#f", "/a?q#f", "/#",
		"/://u:p@h/", "/@", "/*",
		"/" + strings.Repeat("|%", 20<<10), // larger than every buffer
	}
}

func readRequestLine(t *testing.T, heads <-chan string) string {
	t.Helper()
	select {
	case head := <-heads:
		line, _, _ := strings.Cut(head, crlf)
		return line
	case <-time.After(rawIOTimeout):
		t.Fatal("the server received no request")
		return ""
	}
}

// TestPathAndQueryKeepTheirOctets checks HTTP-19 on both routes. Each request
// goes out twice on a connection, because only the second can go the short way.
func TestPathAndQueryKeepTheirOctets(t *testing.T) {
	server, heads := startAnsweringServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	for _, authority := range []string{"", "http://", "http://user:pass@"} {
		for _, method := range []string{"GET", "HEAD", "POST", "OPTIONS", "TRACE", "PROPFIND"} {
			t.Run(method+" "+authority, func(t *testing.T) {
				forEachRoute(t, server, func(t *testing.T, client net.Conn, direct bool) {
					replies := bufio.NewReader(client)
					for _, path := range oddPaths() {
						target, want := path, path
						if authority != "" {
							target = authority + server + path
							if !direct {
								want = "http://" + server + path
							}
						}
						fields := "Host: " + server + crlf
						if method == http.MethodPost {
							fields += "Content-Length: 0" + crlf
						}
						for range 2 {
							if _, err := io.WriteString(client, method+" "+target+" HTTP/1.1"+crlf+fields+crlf); err != nil {
								t.Fatal(err)
							}
							if got, want := readRequestLine(t, heads), method+" "+want+" HTTP/1.1"; got != want {
								t.Fatalf("the server got %.200q, want %.200q", got, want)
							}
							if head, err := readRawHead(replies); err != nil || !strings.HasPrefix(head, "HTTP/1.1 200 ") {
								t.Fatalf("answer %q, %v", head, err)
							}
						}
					}
				})
			})
		}
	}
}

// TestTraceEchoKeepsTheTarget checks point 4 of HTTP-19.
func TestTraceEchoKeepsTheTarget(t *testing.T) {
	addr, _, _ := startServeForTest(t, defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "test-token"}), time.Second)
	for _, path := range oddPaths() {
		for _, prefix := range []string{"", "http://host.example", "http://user:pass@host.example"} {
			client := dialRawClient(t, addr)
			const rest = " HTTP/1.1\r\nHost: host.example\r\nMax-Forwards: 0\r\n\r\n"
			if _, err := io.WriteString(client, "TRACE "+prefix+path+rest); err != nil {
				t.Fatal(err)
			}
			_, echo, _ := strings.Cut(string(readAllUntilClose(t, client)), crlf+crlf)
			if want := "TRACE " + strings.Replace(prefix, "user:pass@", "", 1) + path + rest; echo != want {
				t.Errorf("echo %.200q, want %.200q", echo, want)
			}
		}
	}
}

// TestInvalidTargetOctets checks that HTTP-19 admits no control character, and
// nothing new in the authority.
func TestInvalidTargetOctets(t *testing.T) {
	var targets []string
	for c := range 0x80 {
		if c < ' ' || c == 0x7f {
			for _, format := range []string{"/a%cb", "/?a%cb", "http://HOST/a%c", "http://HOST/?%cb", "http://HOST%c/"} {
				targets = append(targets, fmt.Sprintf(format, c))
			}
		}
	}
	targets = append(targets, "/a b", "/a HTTP/1.1 b", "http://HOST/a\u0020b",
		"http://HOST#f", "http://HOST#f/", "http://HOST#@other.example/", "http://marker#x@HOST/", "http://marker%zz@HOST/",
		"http://HOST\x80/", "http://HOST|/", "http://HOST\\@other.example/", "http?x://HOST/", "*", "a%")
	server, heads := startAnsweringServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	check := func(t *testing.T, addr string) {
		for _, target := range targets {
			client := dialRawClient(t, addr)
			line := "GET " + strings.Replace(target, "HOST", server, 1) + " HTTP/1.1" + crlf
			// A valid request comes first, so that this one could go the short way.
			writeProxyGet(t, client, server, "/")
			readRequestLine(t, heads)
			if _, err := io.WriteString(client, line+"Host: "+server+crlf+crlf); err != nil {
				t.Fatal(err)
			}
			_, answer, _ := bytes.Cut(readAllUntilClose(t, client), []byte(crlf+crlf))
			if !bytes.HasPrefix(answer, []byte("HTTP/1.1 400 ")) || !bytes.Contains(answer, []byte("error=http_request_error")) {
				t.Errorf("%q: answer %q", line, answer)
			}
			if len(heads) != 0 {
				t.Errorf("%q: the server got %q", line, <-heads)
			}
		}
	}
	forEachRoute(t, server, func(t *testing.T, client net.Conn, _ bool) {
		addr := client.RemoteAddr().String()
		check(t, addr)
		logs := captureSlog(t) // debug logging turns the short way off
		check(t, addr)
		if strings.Contains(logs.String(), "marker") {
			t.Error("a malformed target is in the log")
		}
	})
}

// FuzzPathOctets checks that the general path passes a path and query on
// unchanged, or refuses a request whose line another reader could split.
func FuzzPathOctets(f *testing.F) {
	for _, path := range oddPaths()[:20] {
		f.Add(path, true, true)
		f.Add(path, false, false)
	}
	f.Add("/a\tb", true, false)
	f.Add("/a\x7f", false, true)
	f.Fuzz(func(t *testing.T, path string, absolute, toProxy bool) {
		if strings.ContainsAny(path, " \n") || len(path) > maxRequestHead/2 {
			return // another request line, or one that is too long
		}
		path = "/" + path
		prefix, want := "", path
		if absolute {
			prefix = "http://user@host.example"
			if toProxy {
				want = "http://host.example" + path
			}
		}
		req, err := newHeadReader(strings.NewReader("GET " + prefix + path + " HTTP/1.1\r\nHost: host.example\r\n\r\n")).readRequest()
		refused := strings.ContainsFunc(path, func(r rune) bool { return r < ' ' || r == 0x7f })
		if refused != (err != nil) {
			t.Fatalf("%q: refused = %v, error %v", path, refused, err)
		}
		if refused {
			return
		}
		var out bytes.Buffer
		if err := writeRequest(&out, req, toProxy); err != nil {
			t.Fatal(err)
		}
		if line := "GET " + want + " HTTP/1.1\r\nHost: host.example\r\n"; !strings.HasPrefix(out.String(), line) {
			t.Errorf("sent %q, want %q", out.String(), line)
		}
	})
}

// TestOnlyTheRequestLineChanges sends a head larger than the buffer of net/http
// and a body that looks like a request, and expects both unchanged.
func TestOnlyTheRequestLineChanges(t *testing.T) {
	field := "X-Large: " + strings.Repeat("a / HTTP/1.1 ", 1000) + "b" + crlf
	body := strings.Repeat("GET / HTTP/1.1"+crlf+crlf, 1000)
	got := make(chan string, 2)
	server := startRawTCPServer(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		head, _ := readRawHead(reader)
		content := make([]byte, len(body))
		_, _ = io.ReadFull(reader, content)
		got <- head + string(content)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	}).Addr()
	forEachRoute(t, server, func(t *testing.T, client net.Conn, direct bool) {
		if _, err := fmt.Fprintf(client, "POST http://%s/%%|b HTTP/1.1\r\nHost: %s\r\n%sContent-Length: %d\r\n\r\n%s", server, server, field, len(body), body); err != nil {
			t.Fatal(err)
		}
		target := "/%|b"
		if !direct {
			target = "http://" + server + target
		}
		select {
		case message := <-got:
			if !strings.HasPrefix(message, "POST "+target+" HTTP/1.1"+crlf) || !strings.Contains(message, crlf+field) || !strings.HasSuffix(message, crlf+crlf+body) {
				t.Errorf("the server got %.300q", message)
			}
		case <-time.After(rawIOTimeout):
			t.Fatal("the server received no request")
		}
	})
}

// TestSentRequestKeepsItsHost checks that a request that went the short way can
// be named in the log whatever its path holds.
func TestSentRequestKeepsItsHost(t *testing.T) {
	head, _, _, ok := appendFastRequest(nil, []byte("HEAD http://host.example/%| HTTP/1.1\r\nHost: host.example\r\nX: y\r\n\r\n"), testPseudonym)
	if !ok {
		t.Fatal("not a request for the short way")
	}
	if req := parseSentRequest(head); req.Method != http.MethodHead || req.Host != "host.example" || req.Header.Get("X") != "y" {
		t.Errorf("got %s, host %q, fields %v", req.Method, req.Host, req.Header)
	}
}
