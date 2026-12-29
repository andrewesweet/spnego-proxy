package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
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

// resetOnce fails like a socket: it reports a reset once, and then the end of
// the stream.
type resetOnce struct{ reported bool }

func (r *resetOnce) Read([]byte) (int, error) {
	if r.reported {
		return 0, io.EOF
	}
	r.reported = true
	return 0, syscall.ECONNRESET
}

// The short way meets a reset first, so it must hand it on to the path that
// logs it.
func TestPeekHeadKeepsAReset(t *testing.T) {
	r := newHeadReader(new(resetOnce))
	if head := r.peekHead(); len(head) != 0 {
		t.Fatalf("head %q", head)
	}
	req := &http.Request{Method: http.MethodGet}
	for _, want := range []error{syscall.ECONNRESET, io.EOF} {
		if _, err := r.readResponse(req); !errors.Is(err, want) { //nolint:bodyclose // there is no response
			t.Errorf("got %v, want %v", err, want)
		}
	}
}
