package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const largeBody = 1 << 20

func largeReply(chunked bool, size int) (head, body string) {
	body = strings.Repeat("a", size)
	if chunked {
		return "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", size, body)
	}
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", size), body
}

func TestClientThatSendsBeforeItReads(t *testing.T) {
	const upload = 16 << 20
	for _, chunked := range []bool{false, true} {
		for _, way := range []struct {
			name   string
			after  time.Duration
			urgent bool
		}{
			{"at once", 0, false},
			{"later", 200 * time.Millisecond, false},
			{"at once after an urgent byte", 0, true},
			{"later after an urgent byte", 200 * time.Millisecond, true},
		} {
			t.Run(fmt.Sprintf("%s, chunked=%t", way.name, chunked), func(t *testing.T) {
				upstream := startRawTCPServer(t, func(conn net.Conn) {
					r := bufio.NewReader(conn)
					for {
						req, err := http.ReadRequest(r)
						if err != nil {
							return
						}
						if req.Method == http.MethodGet {
							head, body := largeReply(chunked, largeBody)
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
				time.Sleep(way.after)
				if way.urgent {
					sendUrgent(t, client.(*net.TCPConn))
				}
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

func sendUrgent(t *testing.T, conn *net.TCPConn) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if werr := raw.Write(func(fd uintptr) bool {
		err = unix.Sendto(int(fd), []byte("!"), unix.MSG_OOB, nil)
		return true
	}); werr != nil || err != nil {
		t.Fatal(werr, err)
	}
}

func TestClientThatReadsAnotherAnswerFirst(t *testing.T) {
	const body = 2 << 20 // the sockets must hold all of it
	for _, way := range []struct {
		chunked bool
		timeout time.Duration
	}{{false, 0}, {true, 0}, {false, 6 * time.Second}, {true, 6 * time.Second}} {
		t.Run(fmt.Sprintf("chunked=%t, response timeout %v", way.chunked, way.timeout), func(t *testing.T) {
			t.Parallel()
			firstTaken := make(chan struct{})
			var oneAtATime sync.Mutex
			upstream := startRawTCPServer(t, func(conn net.Conn) {
				_ = conn.(*net.TCPConn).SetWriteBuffer(16 << 10)
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				oneAtATime.Lock()
				defer oneAtATime.Unlock()
				if req.URL.Path == "/second" {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
					return
				}
				close(firstTaken)
				head, large := largeReply(way.chunked, body)
				_, _ = io.WriteString(conn, head+large)
			})
			cfg := defaultTestConfig(upstream.Addr(), &stubTokenProvider{token: "tok"})
			cfg.ResponseTimeout = way.timeout
			addr, _, _ := startServeForTest(t, cfg, rawIOTimeout)
			var clients [2]net.Conn
			for i, path := range []string{"first", "second"} {
				clients[i] = dialRawClient(t, addr)
				if err := clients[i].(*net.TCPConn).SetReadBuffer(64 << 10); err != nil {
					t.Fatal(err)
				}
				_ = clients[i].SetDeadline(time.Now().Add(15 * time.Second))
				_, _ = fmt.Fprintf(clients[i], "GET http://a.example/%s HTTP/1.1\r\nHost: a.example\r\n\r\n", path)
				<-firstTaken
			}
			start := time.Now()
			for i, want := range []int64{0, body} {
				resp, err := http.ReadResponse(bufio.NewReader(clients[1-i]), nil)
				if err != nil {
					t.Fatalf("no answer after %v: %v", time.Since(start), err)
				}
				n, err := io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if n != want || err != nil || resp.StatusCode != http.StatusOK {
					t.Errorf("got %s and %d bytes, want %d: %v", resp.Status, n, want, err)
				}
				if i == 0 {
					if waited := time.Since(start); waited > standsFor+4*time.Second { // the rest of the first answer needs up to a second
						t.Errorf("the second answer took %v", waited)
					}
				}
			}
		})
	}
}

func TestClientThatPausesKeepsTheBound(t *testing.T) {
	client, conn := tcpPair(t)
	defer conn.Close() //nolint:errcheck // the client does not read all of it
	if err := client.(*net.TCPConn).SetReadBuffer(16 << 10); err != nil {
		t.Fatal(err)
	}
	r := &sendRoom{conn: conn, patience: standsFor}
	stands := func() bool {
		r.since = time.Now().Add(-standsFor)
		return r.stands()
	}
	if stands() {
		t.Error("a client that has everything counts as one that has stopped")
	}
	go func() { _, _ = conn.Write(make([]byte, 1<<20)) }()
	for end := time.Now().Add(rawIOTimeout); !stands(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a client that takes nothing is not noticed")
		}
	}
	before, _ := progress(conn)
	for now := before; now == before; now, _ = progress(conn) {
		if _, err := io.ReadFull(client, make([]byte, 8<<10)); err != nil {
			t.Fatal(err)
		}
	}
	if stands() {
		t.Error("a client that took a part counts as one that has stopped")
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
		name  string
		body  int
		relay func(*testing.T, *ClientSession) bool
	}{
		{"body with the head", 5, ownPath},
		{"body after the head", 64 << 10, ownPath},
		{"request from the loop", 5, func(t *testing.T, s *ClientSession) bool { return fromLoop(t, s).finish() }},
	} {
		for _, chunked := range []bool{false, true} {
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
					head, body := largeReply(chunked, largeBody)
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

func TestClosedClientCountsAsWaiting(t *testing.T) {
	_, conn := tcpPair(t)
	_ = conn.Close()
	if _, waiting := progress(conn); !waiting {
		t.Error("a client that the kernel tells nothing about never counts as one that has stopped")
	}
}
