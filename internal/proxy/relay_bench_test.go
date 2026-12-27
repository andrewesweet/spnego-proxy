package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// startBenchProxy serves the proxy in front of an upstream proxy that answers a
// GET with bodySize bytes, takes request bodies, and echoes what a tunnel sends.
func startBenchProxy(b *testing.B, bodySize int) string {
	b.Helper()
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		return l
	}
	upstream := listen()
	b.Cleanup(func() { _ = upstream.Close() })
	reply := append(fmt.Appendf(nil, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n", bodySize), make([]byte, bodySize)...)
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReaderSize(conn, 64<<10)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					if req.Method == http.MethodConnect {
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
						_, _ = io.Copy(conn, br)
						return
					}
					_, _ = io.Copy(io.Discard, req.Body)
					if _, err := conn.Write(reply); err != nil {
						return
					}
				}
			}()
		}
	}()

	l := listen()
	cfg := defaultTestConfig(upstream.Addr().String(), &stubTokenProvider{token: "dG9rZW4="})
	cfg.IdleTimeout = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		Serve(ctx, l, cfg, time.Second)
	}()
	b.Cleanup(func() { cancel(); <-served })
	return l.Addr().String()
}

func dialBench(b *testing.B, addr string) (net.Conn, *bufio.Reader) {
	b.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		b.Fatal(err)
	}
	return conn, bufio.NewReaderSize(conn, 64<<10)
}

func exchange(b *testing.B, conn net.Conn, br *bufio.Reader, method, request string) {
	b.Helper()
	if _, err := io.WriteString(conn, request); err != nil {
		b.Fatal(err)
	}
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		b.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		b.Fatalf("status %d", resp.StatusCode)
	}
	if method == http.MethodConnect {
		return // the body is the tunnel
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		b.Fatal(err)
	}
	_ = resp.Body.Close()
}

const benchGET = "GET http://example.test/path?q=1 HTTP/1.1\r\nHost: example.test\r\nUser-Agent: bench\r\nAccept: */*\r\n\r\n"

func BenchmarkSmallGET(b *testing.B) {
	conn, br := dialBench(b, startBenchProxy(b, 64))
	defer func() { _ = conn.Close() }()
	for b.Loop() {
		exchange(b, conn, br, http.MethodGet, benchGET)
	}
}

func BenchmarkLargeGET(b *testing.B) {
	const size = 8 << 20
	conn, br := dialBench(b, startBenchProxy(b, size))
	defer func() { _ = conn.Close() }()
	b.SetBytes(size)
	for b.Loop() {
		exchange(b, conn, br, http.MethodGet, benchGET)
	}
}

func BenchmarkTunnel(b *testing.B) {
	addr := startBenchProxy(b, 0)
	message := make([]byte, 1024)
	for b.Loop() {
		conn, br := dialBench(b, addr)
		exchange(b, conn, br, http.MethodConnect, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\nUser-Agent: bench\r\n\r\n")
		if _, err := conn.Write(message); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(br, message); err != nil {
			b.Fatal(err)
		}
		_ = conn.Close()
	}
}
