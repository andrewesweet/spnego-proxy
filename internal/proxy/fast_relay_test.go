package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestBareLFReplyIsNotWaitedFor checks that the short way hands a head that ends
// with bare LF to the general path at once, although no more bytes come.
func TestBareLFReplyIsNotWaitedFor(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodConnect} {
		t.Run(method, func(t *testing.T) {
			upstream := startRawTCPServer(t, func(conn net.Conn) {
				br := bufio.NewReader(conn)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					if req.Method == http.MethodConnect {
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\n\n")
						_, _ = io.Copy(io.Discard, br)
						return
					}
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\nContent-Length: 0\n\n")
				}
			})
			p := NewProxyUnderTest(t, upstream.Addr())
			defer p.Close()
			conn := dialRawClient(t, p.Addr())
			defer func() { _ = conn.Close() }() // before p, which waits for the tunnel
			br := bufio.NewReader(conn)
			// The first GET opens the upstream connection, the second goes the
			// short way.
			requests := []string{"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n", "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n"}
			if method == http.MethodConnect {
				requests = []string{"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"}
			}
			for _, request := range requests {
				_, _ = io.WriteString(conn, request)
				resp, err := http.ReadResponse(br, &http.Request{Method: method})
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				assertStatusCode(t, resp, http.StatusOK)
			}
		})
	}
}

func TestShutdownDropsFastRequest(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &ClientSession{ctx: ctx, conn: server, cfg: Config{ReadTimeout: time.Second, Pseudonym: testPseudonym}, fast: true}
	s.reqReader = newHeadReader(&shutdownInjectingReader{
		cancel: cancel,
		r:      strings.NewReader("CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"),
	})
	var fast fastRequest
	req, err := s.readRequest(&fast)
	if !errors.Is(err, errSessionShutdown) || req != nil || fast != (fastRequest{}) {
		t.Errorf("got %v, %v and %+v; nothing may be forwarded", req, err, fast)
	}
}

// TestFastPathDropsConnectionWithUnreadBytes checks that a kept connection is
// given up at the first check that finds an unread byte. On some systems this
// check takes the byte, so a second one would find nothing.
func TestFastPathDropsConnectionWithUnreadBytes(t *testing.T) {
	_, conn, peer, upstream := newTunnelTestConnections(t, "tcp")
	if _, err := io.WriteString(peer, "x"); err != nil {
		t.Fatal(err)
	}
	server := newResponseConn(upstream, 0)
	s := &ClientSession{conn: conn, cfg: Config{Pseudonym: testPseudonym}, fast: true, proxyConn: server, upstreamReader: newHeadReader(server)}
	// Until the byte arrives, a request is taken.
	for deadline := time.Now().Add(rawIOTimeout); ; time.Sleep(time.Millisecond) {
		s.reqReader = newHeadReader(strings.NewReader("GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n"))
		if _, err := s.reqReader.Peek(1); err != nil {
			t.Fatal(err)
		}
		var fast fastRequest
		if !s.takeFastRequest(&fast) {
			break
		}
		fast.release()
		if time.Now().After(deadline) {
			t.Fatal("the unread byte was not noticed")
		}
	}
	if s.proxyConn != nil {
		t.Error("kept the connection")
	}
}

// TestFirstLongAnswerIsSpliced checks that the first request of a connection, which
// goes the general way, does not have its long answer copied. The short way keeps
// the order of the fields, and only it splices.
func TestFirstLongAnswerIsSpliced(t *testing.T) {
	body := strings.Repeat("0123456789abcdef", 1<<16)
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nX-Second: 2\r\nX-First: 1\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	})
	p := NewProxyUnderTest(t, upstream.Addr())
	defer p.Close()
	for _, tc := range []struct {
		name, request string
		short         bool
	}{
		{"plain", "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n", true},
		{"close", "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n", false},
		{"HTTP/1.0", "GET http://example.test/ HTTP/1.0\r\nHost: example.test\r\n\r\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := dialRawClient(t, p.Addr())
			defer func() { _ = conn.Close() }()
			_, _ = io.WriteString(conn, tc.request)
			br := bufio.NewReader(conn)
			var head strings.Builder
			for !strings.HasSuffix(head.String(), "\r\n\r\n") {
				line, err := br.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				head.WriteString(line)
			}
			if short := strings.Index(head.String(), "X-Second") < strings.Index(head.String(), "X-First"); short != tc.short {
				t.Errorf("answer went the short way: %v, want %v", short, tc.short)
			}
			got := make([]byte, len(body))
			if _, err := io.ReadFull(br, got); err != nil || string(got) != body {
				t.Fatalf("body differs, error %v", err)
			}
		})
	}
}
