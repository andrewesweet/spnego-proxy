package proxy

import (
	"bufio"
	"bytes"
	"crypto/sha256"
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
func bulkData(seed uint64, n int) []byte {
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
			for rest := down; len(rest) > 0; {
				n := min(len(rest), 1+rand.IntN(200<<10))
				if rand.IntN(4) == 0 {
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
// ends after the idle timeout, with bytes on their way inside the kernel.
func TestTunnelBulkStalledReader(t *testing.T) {
	client, conn, peer, upstream := newTunnelTestConnections(t, "tcp")
	done := make(chan struct{})
	go func() {
		defer close(done)
		newTunnel(conn, upstream, bufio.NewReader(conn), bufio.NewReader(upstream), 300*time.Millisecond).run()
	}()
	go func() { _, _ = peer.Write(make([]byte, 64<<20)) }()
	_, _ = io.ReadFull(client, make([]byte, 1<<20))
	waitForDone(t, done)
}

func TestBulkBodiesKeepConnections(t *testing.T) {
	sizes := []int{0, 1, 4096, spliceWorthwhile - 1, spliceWorthwhile, 100_000, 1 << 20, 9<<20 + 7}
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		br := bufio.NewReader(conn)
		for i := range sizes {
			req, err := http.ReadRequest(br)
			if err != nil {
				t.Errorf("read request %d: %v", i, err)
				return
			}
			checkBulk(t, fmt.Sprint("request ", i), &slowReader{Reader: req.Body}, bulkData(uint64(i), sizes[i]))
			body := bulkData(uint64(100+i), sizes[len(sizes)-1-i])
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
		_, _ = conn.Write(bulkData(uint64(i), size))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("response %d: %v", i, err)
		}
		checkBulk(t, fmt.Sprint("response ", i), &slowReader{Reader: resp.Body}, bulkData(uint64(100+i), sizes[len(sizes)-1-i]))
	}
}

// TestBulkBodyCutShort checks that a response body that ends early is not
// passed off as whole: the client's connection must end too.
func TestBulkBodyCutShort(t *testing.T) {
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n"+strings.Repeat("x", 1_000_000))
	})
	p := NewProxyUnderTest(t, upstream.Addr())
	defer p.Close()
	conn := dialRawClient(t, p.Addr())
	writeProxyGet(t, conn, "example.test", "/")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, resp.Body); err != io.ErrUnexpectedEOF || n != 1_000_000 {
		t.Errorf("got %d bytes and %v, want 1000000 and an unexpected EOF", n, err)
	}
}
