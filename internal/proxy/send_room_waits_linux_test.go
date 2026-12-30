package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const largeBody = 1 << 20

func largeReply(chunked bool) (head, body string) {
	body = strings.Repeat("a", largeBody)
	if chunked {
		return "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", largeBody, body)
	}
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", largeBody), body
}

func TestClientThatSendsBeforeItReads(t *testing.T) {
	const upload = 16 << 20
	for _, chunked := range []bool{false, true} {
		for name, after := range map[string]time.Duration{"at once": 0, "later": 200 * time.Millisecond} {
			t.Run(fmt.Sprintf("%s, chunked=%t", name, chunked), func(t *testing.T) {
				upstream := startRawTCPServer(t, func(conn net.Conn) {
					r := bufio.NewReader(conn)
					for {
						req, err := http.ReadRequest(r)
						if err != nil {
							return
						}
						if req.Method == http.MethodGet {
							head, body := largeReply(chunked)
							_, _ = io.WriteString(conn, head+body)
							continue
						}
						n, _ := io.Copy(io.Discard, req.Body)
						_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nX-Took: %d\r\nContent-Length: 0\r\n\r\n", n)
					}
				})
				addr, _, _ := startServeForTest(t, defaultTestConfig(upstream.Addr(), &stubTokenProvider{token: "tok"}), rawIOTimeout)
				client := dialRawClient(t, addr)
				if err := client.(*net.TCPConn).SetReadBuffer(64 << 10); err != nil {
					t.Fatal(err)
				}
				_ = client.SetDeadline(time.Now().Add(rawIOTimeout))
				_, _ = io.WriteString(client, "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n")
				time.Sleep(after)
				_, _ = fmt.Fprintf(client, "POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\nContent-Length: %d\r\n\r\n", upload)
				if n, err := client.Write(make([]byte, upload)); err != nil {
					t.Fatalf("the proxy waits for the client after %d bytes of its upload: %v", n, err)
				}
				r := bufio.NewReader(client)
				for i, want := range []string{"", fmt.Sprint(upload)} {
					resp, err := http.ReadResponse(r, nil)
					if err != nil {
						t.Fatal(err)
					}
					n, err := io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if err != nil || i == 0 && n != largeBody || resp.Header.Get("X-Took") != want {
						t.Errorf("answer %d has %d bytes, X-Took %q, %v", i, n, resp.Header.Get("X-Took"), err)
					}
				}
			})
		}
	}
}

func TestAnswerAfterAnUploadHasNoBound(t *testing.T) {
	ownPath := func(_ *testing.T, s *ClientSession) bool {
		var fr fastRequest
		return s.takeFastRequest(&fr) && s.relayFast(fr)
	}
	fromLoop := func(t *testing.T, s *ClientSession) *loopRelay {
		r := &loopRelay{s: s}
		buffered, _ := s.reqReader.Peek(s.reqReader.Reader.Buffered())
		if !rewriteRequest(&s.cfg, buffered[:headEnd(buffered)], &r.fast) {
			t.Fatal("the loop does not take this request")
		}
		r.headLen = r.fast.headLen
		_, _ = s.proxyConn.Write(append(*r.fast.out, buffered[r.headLen:]...))
		_, _ = s.reqReader.Discard(len(buffered))
		return r
	}
	for _, way := range []struct {
		name    string
		body    int
		chunked bool
		relay   func(*testing.T, *ClientSession) bool
	}{
		{"body with the head", 5, true, ownPath},
		{"body after the head", 64 << 10, true, ownPath},
		{"request from the loop", 5, true, func(t *testing.T, s *ClientSession) bool { return fromLoop(t, s).finish() }},
		{"answer from the loop", 5, false, func(t *testing.T, s *ClientSession) bool {
			r := fromLoop(t, s)
			head := s.proxyConn.reader.peekHead()
			got, _ := s.proxyConn.reader.Peek(s.proxyConn.reader.Reader.Buffered())
			r.answering, r.toClient, r.bodyLeft = true, slices.Clone(got), int64(largeBody-len(got)+len(head))
			_, _ = s.proxyConn.reader.Discard(len(got))
			return r.finish()
		}},
	} {
		for _, chunked := range []bool{false, true} {
			if chunked && !way.chunked {
				continue
			}
			t.Run(fmt.Sprintf("%s, chunked=%t", way.name, chunked), func(t *testing.T) {
				client, near := tcpPair(t)
				server, upstream := tcpPair(t)
				defer near.Close()     //nolint:errcheck // nobody reads the answer
				defer upstream.Close() //nolint:errcheck // end of the test
				if err := client.(*net.TCPConn).SetReadBuffer(16 << 10); err != nil {
					t.Fatal(err)
				}
				go func() {
					req, err := http.ReadRequest(bufio.NewReader(upstream))
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, req.Body)
					head, body := largeReply(chunked)
					_, _ = io.WriteString(upstream, head+body)
				}()
				s := newClientSession(t.Context(), near, Config{Pseudonym: testPseudonym})
				s.fast, s.proxyConn = true, newResponseConn(newDirectConn(server), 0)
				_ = near.SetWriteDeadline(time.Now().Add(rawIOTimeout))
				_, _ = fmt.Fprintf(client, "POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\nContent-Length: %d\r\n\r\n%s", way.body, strings.Repeat("b", way.body))
				if _, err := s.reqReader.Peek(1); err != nil {
					t.Fatal(err)
				}
				if !way.relay(t, s) {
					t.Error("the answer waits for a client that does not read yet")
				}
			})
		}
	}
}
