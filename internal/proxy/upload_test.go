package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// forEachUpload runs test for each way in which a body can travel. The first
// request on a client connection takes the general path. A second one on the
// upstream route can take the fast path, and splice.
func forEachUpload(t *testing.T, timeout time.Duration, serve func(conn net.Conn, br *bufio.Reader, req *http.Request) bool, test func(t *testing.T, client net.Conn, br *bufio.Reader, host string)) {
	t.Helper()
	certPEM, keyPEM := generateTestCert(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	for _, route := range []string{"upstream", "fast", "TLS", "fast TLS", "direct"} {
		t.Run(route, func(t *testing.T) {
			secure := strings.HasSuffix(route, "TLS")
			srv := startRawTCPServer(t, func(conn net.Conn) {
				if secure {
					conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				}
				br := bufio.NewReader(conn)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					if req.Method == http.MethodGet {
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nwarm")
					} else if !serve(conn, br, req) {
						return
					}
				}
			})
			cfg := defaultTestConfig(srv.Addr(), &stubTokenProvider{token: "test-token"})
			cfg.ResponseTimeout = timeout
			cfg.UpstreamTLS.Enabled = secure
			cfg.UpstreamTLS.TLSConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
			if route == "direct" {
				cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
			}
			addr, _, _ := startServeForTest(t, cfg, time.Second)
			client := dialRawClient(t, addr)
			br := bufio.NewReader(client)
			if strings.HasPrefix(route, "fast") {
				warm(t, client, br, srv.Addr())
			}
			test(t, client, br, srv.Addr())
		})
	}
}

func warm(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
	t.Helper()
	writeProxyGet(t, client, host, "/")
	if body, _ := pipelineResponse(t, br, http.MethodGet, 200, "", false); body != "warm" {
		t.Fatalf("GET got %q", body)
	}
}

func writePostHead(t *testing.T, client net.Conn, host string, length int) {
	t.Helper()
	if _, err := fmt.Fprintf(client, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", host, host, length); err != nil {
		t.Fatal(err)
	}
}

// A server that refuses a body it does not read must not leave the client
// without the answer, or without the time to read it (HTTP-18).
func TestUploadStopsAtAnEarlyError(t *testing.T) {
	const size = 16 << 20
	upload := make(chan struct{})
	serve := func(conn net.Conn, _ *bufio.Reader, _ *http.Request) bool {
		<-upload // the client's writer has stalled, so ours has too
		_, _ = io.WriteString(conn, "HTTP/1.1 413 Content Too Large\r\nContent-Length: 7\r\n\r\nrefused")
		time.Sleep(200 * time.Millisecond)
		n, _ := io.Copy(io.Discard, conn) // ends when the proxy closes
		if n >= size {
			t.Errorf("the server got all %d octets", n)
		}
		return false
	}
	forEachUpload(t, 0, serve, func(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
		writePostHead(t, client, host, size)
		var written atomic.Int64
		done := make(chan error, 1)
		go func() {
			block := make([]byte, 32<<10)
			for range size / len(block) {
				n, err := client.Write(block)
				written.Add(int64(n))
				if err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		for last := int64(-1); written.Load() != last; time.Sleep(100 * time.Millisecond) {
			last = written.Load()
		}
		upload <- struct{}{}
		answered := time.Now()
		if body, _ := pipelineResponse(t, br, http.MethodPost, 413, "", true); body != "refused" {
			t.Errorf("body %q", body)
		}
		if waited := time.Since(answered); waited > time.Second {
			t.Errorf("the answer took %v", waited)
		}
		if err := <-done; err != nil {
			t.Errorf("the client was cut off while it wrote: %v", err)
		}
	})
}

// A server may answer with success before it has read the body, and may need
// its answer read to read on. An echo of a body larger than all the socket
// buffers shows both. The connections stay usable.
func TestUploadGoesOnBesideASuccessfulAnswer(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789abcdef"), 1<<20)
	var requests atomic.Int64
	serve := func(conn net.Conn, _ *bufio.Reader, req *http.Request) bool {
		requests.Add(1)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
		out := httputil.NewChunkedWriter(conn)
		if _, err := io.Copy(out, req.Body); err != nil {
			return false
		}
		_ = out.Close()
		_, err := io.WriteString(conn, "\r\n")
		return err == nil
	}
	forEachUpload(t, 0, serve, func(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
		go func() {
			writePostHead(t, client, host, len(body))
			_, _ = client.Write(body)
		}()
		if got, _ := pipelineResponse(t, br, http.MethodPost, 200, "", false); got != string(body) {
			t.Fatalf("%d octets came back, want %d", len(got), len(body))
		}
		warm(t, client, br, host)
	})
}

// The whole answer can come first, and the body after it.
func TestUploadFinishesAfterTheAnswer(t *testing.T) {
	const body = "the rest of the body"
	received := make(chan string, 1)
	serve := func(conn net.Conn, _ *bufio.Reader, req *http.Request) bool {
		_, _ = io.WriteString(conn, "HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 5\r\n\r\nmoved")
		got, err := io.ReadAll(req.Body)
		received <- string(got)
		return err == nil
	}
	forEachUpload(t, time.Second, serve, func(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
		writePostHead(t, client, host, len(body))
		if got, _ := pipelineResponse(t, br, http.MethodPost, 302, "", false); got != "moved" {
			t.Fatalf("answer %q", got)
		}
		_, _ = io.WriteString(client, body)
		if got := <-received; got != body {
			t.Fatalf("the server got %q", got)
		}
		warm(t, client, br, host)
	})
}

// An error that answers a complete request is no reason to close, however
// soon it comes.
func TestUploadErrorAfterTheBodyKeepsConnections(t *testing.T) {
	serve := func(conn net.Conn, _ *bufio.Reader, req *http.Request) bool {
		if _, err := io.Copy(io.Discard, req.Body); err != nil {
			return false
		}
		_, err := io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
		return err == nil
	}
	forEachUpload(t, time.Second, serve, func(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
		for i := range 50 {
			size := 1 << (i % 17)
			writePostHead(t, client, host, size)
			_, _ = client.Write(make([]byte, size))
			pipelineResponse(t, br, http.MethodPost, 404, "", false)
		}
	})
}

// The end of the server stops the upload, even while the client is silent. An
// answer that it sent before is still relayed.
func TestUploadStopsWhenTheServerCloses(t *testing.T) {
	for _, answered := range []bool{false, true} {
		t.Run(fmt.Sprintf("answered=%t", answered), func(t *testing.T) {
			serve := func(conn net.Conn, _ *bufio.Reader, _ *http.Request) bool {
				if answered {
					_, _ = io.WriteString(conn, "HTTP/1.1 503 Busy\r\nContent-Length: 4\r\n\r\nbusy")
				}
				return false
			}
			forEachUpload(t, 0, serve, func(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
				writePostHead(t, client, host, 1<<20)
				_, _ = client.Write(make([]byte, 8<<10))
				status, errorType := http.StatusBadGateway, errorTypeConnectionTerminated
				if answered {
					status, errorType = http.StatusServiceUnavailable, ""
				}
				pipelineResponse(t, br, http.MethodPost, status, errorType, true)
			})
		})
	}
}

// -response-timeout limits the gaps in an early error, but not the time in
// which the client sends its body.
func TestUploadErrorBodyTimesOut(t *testing.T) {
	const timeout = 200 * time.Millisecond
	serve := func(conn net.Conn, _ *bufio.Reader, _ *http.Request) bool {
		time.Sleep(2 * timeout)
		_, _ = io.WriteString(conn, "HTTP/1.1 500 Broken\r\nContent-Length: 10\r\n\r\npart")
		_, _ = io.Copy(io.Discard, conn)
		return false
	}
	forEachUpload(t, timeout, serve, func(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
		writePostHead(t, client, host, 1<<20)
		_, _ = client.Write(make([]byte, 8<<10))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 500 || string(body) != "part" || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("status %d, body %q, %v", resp.StatusCode, body, err)
		}
	})
}
