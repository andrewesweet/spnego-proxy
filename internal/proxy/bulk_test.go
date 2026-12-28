package proxy

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// bulkData returns bytes in which a lost, repeated or moved part shows.
func bulkData(seed, n int) []byte {
	b := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{byte(seed)}).Read(b)
	return b
}

// slowReader lets the sender fill the socket buffers now and then.
type slowReader struct {
	io.Reader
	reads int
}

func (r *slowReader) Read(p []byte) (int, error) {
	if r.reads++; r.reads%64 == 0 {
		time.Sleep(time.Millisecond)
	}
	return r.Reader.Read(p)
}

func checkBulk(t *testing.T, what string, r io.Reader, want []byte) {
	t.Helper()
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil || n != int64(len(want)) {
		t.Errorf("%s: got %d of %d bytes: %v", what, n, len(want), err)
		return
	}
	if sum := sha256.Sum256(want); !bytes.Equal(h.Sum(nil), sum[:]) {
		t.Errorf("%s: the bytes differ", what)
	}
}

func TestTunnelBulkBothWays(t *testing.T) {
	up, down := bulkData(1, 24<<20+17), bulkData(2, 24<<20+4099)
	done := make(chan struct{})
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		defer close(done)
		br := bufio.NewReader(conn)
		if _, err := http.ReadRequest(br); err != nil {
			t.Errorf("read CONNECT: %v", err)
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			// Small and large writes, so that the copy changes its method.
			for i, rest := 1, down; len(rest) > 0; i++ {
				n := min(len(rest), i*7919%(200<<10))
				if i%4 == 0 {
					n = min(n, 100)
				}
				if _, err := conn.Write(rest[:n]); err != nil {
					t.Errorf("send down: %v", err)
					return
				}
				rest = rest[n:]
			}
			_ = conn.(*net.TCPConn).CloseWrite()
		}()
		checkBulk(t, "up", &slowReader{Reader: br}, up)
		<-sent
	})
	p := NewProxyUnderTest(t, upstream.Addr())
	defer p.Close()
	p.SetIdleTimeout(10 * time.Second)

	conn := dialRawClient(t, p.Addr())
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	assertStatusCode(t, resp, http.StatusOK)
	go func() {
		if _, err := conn.Write(up); err != nil {
			t.Errorf("send up: %v", err)
		}
		_ = conn.(*net.TCPConn).CloseWrite()
	}()
	checkBulk(t, "down", &slowReader{Reader: br}, down)
	waitForDone(t, done)
}

// TestTunnelBulkStalledReader checks that a tunnel whose reader takes nothing
// is cut at the T limit and closes within the final F drain, with bytes on
// their way inside the kernel.
func TestTunnelBulkStalledReader(t *testing.T) {
	client, conn, peer, upstream := newTunnelTestConnections(t, "tcp")
	const idleTimeout = 300 * time.Millisecond
	relay := newTunnel(conn, upstream, bufio.NewReader(conn), bufio.NewReader(upstream), idleTimeout)
	done := make(chan struct{})
	go func() {
		defer close(done)
		relay.run()
	}()
	sent := make(chan error, 1)
	go func() {
		_, err := peer.Write(make([]byte, 64<<20))
		sent <- err
	}()
	if _, err := io.ReadFull(client, make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	// The kernel can still accept writes after the application stops
	// reading. Bound the whole wait, then measure T and F separately.
	select {
	case <-done:
	case <-time.After(idleTimeout + lingerTimeout + 3*time.Second):
		t.Fatalf("stalled tunnel still open, quiet for %v", relay.clock.quietFor())
	}
	if relay.reason != "idle_timeout" && relay.reason != "write_timeout" {
		t.Fatalf("unexpected close reason %q", relay.reason)
	}
	last := relay.clock.origin.Add(time.Duration(relay.clock.last.Load()))
	if idle := relay.cutAt.Sub(last); idle < idleTimeout*9/10 || idle > idleTimeout+time.Second {
		t.Errorf("cut after %v without progress, want %v", idle, idleTimeout)
	}
	if drain := time.Since(relay.cutAt); drain > lingerTimeout+time.Second {
		t.Errorf("drain took %v, limit %v", drain, lingerTimeout)
	}
	if err := <-sent; err == nil {
		t.Error("the sender could send everything")
	}
}

// TestTunnelWriteDeadlineAfterBufferedBytes checks that bytes which came with
// the CONNECT leave no write deadline behind: the client may send more after a
// long download.
func TestTunnelWriteDeadlineAfterBufferedBytes(t *testing.T) {
	client, conn, peer, upstream := newTunnelTestConnections(t, "tcp")
	if _, err := io.WriteString(client, "first"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	if _, err := reader.Peek(len("first")); err != nil {
		t.Fatal(err)
	}
	const idleTimeout = 300 * time.Millisecond
	done := make(chan struct{})
	go func() {
		defer close(done)
		newTunnel(conn, upstream, reader, bufio.NewReader(upstream), idleTimeout).run()
	}()
	for range 8 {
		time.Sleep(idleTimeout / 5)
		if _, err := io.WriteString(peer, "x"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := io.WriteString(client, "second"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("firstsecond"))
	if _, err := io.ReadFull(peer, got); err != nil || string(got) != "firstsecond" {
		t.Errorf("got %q, %v", got, err)
	}
	if _, err := io.ReadFull(client, got[:8]); err != nil || string(got[:8]) != "xxxxxxxx" {
		t.Fatalf("download = %q, %v", got[:8], err)
	}
	_ = client.Close()
	_ = peer.Close()
	waitForDone(t, done)
}

func TestBulkBodiesKeepConnections(t *testing.T) {
	const spliced = 32 << 10 // Linux moves bodies from this size inside the kernel
	sizes := []int{0, 1, 4096, spliced - 1, spliced, 100_000, 1 << 20, 9<<20 + 7}
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		br := bufio.NewReader(conn)
		for i := range sizes {
			req, err := http.ReadRequest(br)
			if err != nil {
				t.Errorf("read request %d: %v", i, err)
				return
			}
			checkBulk(t, fmt.Sprint("request ", i), &slowReader{Reader: req.Body}, bulkData(i, sizes[i]))
			body := bulkData(100+i, sizes[len(sizes)-1-i])
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(body))
			_, _ = conn.Write(body)
		}
	})
	p := NewProxyUnderTest(t, upstream.Addr())
	defer p.Close()

	conn := dialRawClient(t, p.Addr())
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	for i, size := range sizes {
		_, _ = fmt.Fprintf(conn, "POST http://example.test/%d HTTP/1.1\r\nHost: example.test\r\nContent-Length: %d\r\n\r\n", i, size)
		_, _ = conn.Write(bulkData(i, size))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("response %d: %v", i, err)
		}
		checkBulk(t, fmt.Sprint("response ", i), &slowReader{Reader: resp.Body}, bulkData(100+i, sizes[len(sizes)-1-i]))
		_ = resp.Body.Close()
	}
}

// TestBulkBodyCutShort checks that a response body that ends early is not
// passed off as whole: the client's connection must end too.
func TestBulkBodyCutShort(t *testing.T) {
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		br := bufio.NewReader(conn)
		// The first request on a connection never goes the short way.
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n"+strings.Repeat("x", 1_000_000))
	})
	p := NewProxyUnderTest(t, upstream.Addr())
	defer p.Close()
	conn := dialRawClient(t, p.Addr())
	br := bufio.NewReader(conn)
	writeProxyGet(t, conn, "example.test", "/")
	if _, err := http.ReadResponse(br, nil); err != nil { //nolint:bodyclose // no body
		t.Fatal(err)
	}
	writeProxyGet(t, conn, "example.test", "/")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if n, err := io.Copy(io.Discard, resp.Body); !errors.Is(err, io.ErrUnexpectedEOF) || n != 1_000_000 {
		t.Errorf("got %d bytes and %v, want 1000000 and an unexpected EOF", n, err)
	}
}
