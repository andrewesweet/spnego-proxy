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
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// forEachUpload runs test for each way in which a body can travel. The first
// request on a client connection takes the general path. A second one on the
// upstream route can take the fast path, and splice.
func forEachUpload(t *testing.T, timeout time.Duration, serve func(conn net.Conn, br *bufio.Reader, req *http.Request) bool, test func(t *testing.T, client net.Conn, br *bufio.Reader, host string)) {
	t.Helper()
	runUploads(t, timeout, false, serve, test)
}

// runUploads is forEachUpload for tests that may run at the same time. Each one
// waits for its turn before it opens a connection, because the time limits of
// all connections begin there.
func runUploads(t *testing.T, timeout time.Duration, parallel bool, serve func(conn net.Conn, br *bufio.Reader, req *http.Request) bool, test func(t *testing.T, client net.Conn, br *bufio.Reader, host string)) {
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
			if parallel {
				t.Parallel()
			}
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

func writePostHead(t *testing.T, client net.Conn, host string, length int64) {
	t.Helper()
	if _, err := fmt.Fprintf(client, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", host, host, length); err != nil {
		t.Fatal(err)
	}
}

// A server that refuses a body it does not read must not leave the client
// without the answer, or without the time to read it (HTTP-18).
func TestUploadStopsAtAnEarlyError(t *testing.T) {
	const size = 16 << 20
	upload := make(chan int64)
	serve := func(conn net.Conn, br *bufio.Reader, _ *http.Request) bool {
		stalled := <-upload // the client's writer has stalled, so ours has too
		_, _ = io.WriteString(conn, "HTTP/1.1 413 Content Too Large\r\nContent-Length: 7\r\n\r\nrefused")
		time.Sleep(200 * time.Millisecond)
		n, _ := io.Copy(io.Discard, br) // ends when the proxy closes
		if n > stalled {
			t.Errorf("the server got %d octets, but the client had sent only %d before the answer", n, stalled)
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
		upload <- written.Load()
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

// forEachRefusedUpload runs answer on a server that refuses an upload, and checks
// that the client gets the whole refusal in the given time. The client falls
// silent after 8 KiB or sends without a pause. With a response timeout of 2 s
// the pause that ends the request is 1 s.
func forEachRefusedUpload(t *testing.T, answer func(t *testing.T, conn net.Conn, br *bufio.Reader, pause time.Duration), limit func(pause time.Duration) time.Duration) {
	// No proxy sends this much before it sees the answer, however late it runs.
	// After the whole request there would be nothing to stop or to end.
	const size = 1 << 40
	for _, timeout := range []time.Duration{0, 2 * time.Second} {
		pause := answerPause
		if timeout > 0 {
			pause = timeout / 2
		}
		for _, stalls := range []bool{true, false} {
			t.Run(fmt.Sprintf("timeout=%v/stalls=%t", timeout, stalls), func(t *testing.T) {
				serve := func(conn net.Conn, br *bufio.Reader, _ *http.Request) bool {
					if !stalls {
						time.Sleep(500 * time.Millisecond) // the proxy's writer blocks by then
					}
					answer(t, conn, br, pause)
					return false
				}
				runUploads(t, timeout, true, serve, func(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
					writePostHead(t, client, host, size)
					start, sent := time.Now(), make(chan struct{})
					go func() {
						defer close(sent)
						block := make([]byte, 8<<10)
						_, err := client.Write(block)
						for !stalls && err == nil {
							_, err = client.Write(block)
						}
					}()
					_ = client.SetReadDeadline(start.Add(limit(pause)))
					resp, err := http.ReadResponse(br, nil)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = resp.Body.Close() }()
					if body, err := io.ReadAll(resp.Body); resp.StatusCode != 413 || string(body) != "refused" || err != nil {
						t.Errorf("after %v: status %d, body %q, %v", time.Since(start), resp.StatusCode, body, err)
					}
					_ = client.Close()
					<-sent
				})
			})
		}
	}
}

const refusalHead = "HTTP/1.1 413 Content Too Large\r\nContent-Length: 7\r\n\r\n"

// A server may refuse an upload and still read the request to its end before it
// sends the rest of its answer. The proxy has stopped the upload, so it must end
// the request too. Otherwise all three wait for each other.
func TestUploadRefusedByAServerThatReadsOn(t *testing.T) {
	forEachRefusedUpload(t, func(t *testing.T, conn net.Conn, br *bufio.Reader, pause time.Duration) {
		_, _ = io.WriteString(conn, refusalHead+"ref")
		start := time.Now()
		// A cut TLS record would be an error here, and OpenSSL would not send the
		// rest of the answer then.
		if _, err := io.Copy(io.Discard, br); err != nil {
			t.Errorf("the request ended with %v", err)
		}
		if took := time.Since(start); took < pause*9/10 {
			t.Errorf("the request ended %v after the last part of the answer, want %v", took, pause)
		}
		_, _ = io.WriteString(conn, "used")
	}, func(pause time.Duration) time.Duration { return pause + 3*time.Second })
}

// Many servers drop the rest of their answer when the request ends early. So it
// must not end while the answer still comes, however long that takes.
func TestUploadRefusedInParts(t *testing.T) {
	forEachRefusedUpload(t, func(t *testing.T, conn net.Conn, br *bufio.Reader, pause time.Duration) {
		// The three gaps together are longer than the pause.
		answerInParts(t, conn, br, pause/2, refusalHead, "ref", "us", "ed")
	}, func(pause time.Duration) time.Duration { return 3*pause/2 + 3*time.Second })
}

// Without a length, an answer that the server drops at the end of the request
// would look complete. So the request does not end, however long the pause is.
func TestUploadRefusedWithoutALength(t *testing.T) {
	forEachRefusedUpload(t, func(t *testing.T, conn net.Conn, br *bufio.Reader, pause time.Duration) {
		answerInParts(t, conn, br, pause*3/2, "HTTP/1.1 413 Content Too Large\r\n\r\nref", "used")
	}, func(pause time.Duration) time.Duration { return 3*pause/2 + 3*time.Second })
}

// answerInParts sends an answer with gaps and then ends it. It closes at once if
// the request ends before that.
func answerInParts(t *testing.T, conn net.Conn, br *bufio.Reader, gap time.Duration, parts ...string) {
	t.Helper()
	var finished atomic.Bool
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_, _ = io.Copy(io.Discard, br)
		if !finished.Load() {
			t.Error("the request ended before the answer")
			_ = conn.Close()
		}
	}()
	for i, part := range parts {
		if i > 0 {
			time.Sleep(gap)
		}
		finished.Store(i == len(parts)-1)
		if _, err := io.WriteString(conn, part); err != nil {
			break
		}
	}
	_ = closeWrite(conn)
	<-ended
}

// The end of a stopped request must not hold up the answer. With TLS it is an
// alert behind the rest of a record that the stop has cut off, and a server that
// reads nothing leaves no room for either. It gets both once it reads.
func TestUploadRefusedWithoutRoomForAnAlert(t *testing.T) {
	_, _, peer, upstream := newTunnelTestConnections(t, "tls")
	tc := peer.(*upstreamTLSConn)
	socket := tc.transport.Conn
	stuck, far := net.Pipe() // nobody reads it yet
	defer func() { _, _ = stuck.Close(), far.Close() }()
	tc.transport.Conn = stuck
	written := make(chan error, 1)
	go func() {
		_, err := peer.Write(bytes.Repeat([]byte("x"), 32<<10))
		written <- err
	}()
	if _, err := io.CopyN(socket, far, 100); err != nil { // the record has begun
		t.Fatal(err)
	}
	tc.transport.keepRecords()
	_ = peer.SetWriteDeadline(time.Now())
	if err := <-written; err != errUploadStopped || !tc.transport.hasKept() { //nolint:errorlint // it is not wrapped
		t.Fatalf("the stopped write gave %v", err)
	}
	_ = peer.SetWriteDeadline(time.Time{})
	u := &upload{server: newResponseConn(peer, 0)}
	start := time.Now()
	u.endRequest()
	if took := time.Since(start); took > time.Second {
		t.Errorf("the answer waited %v for the alert", took)
	}
	time.Sleep(20 * time.Millisecond)
	go func() { _, _ = io.Copy(socket, far) }()
	// The record that had begun, and nothing of the next one.
	if n, err := io.Copy(io.Discard, upstream); n != tlsRecordSize || err != nil {
		t.Errorf("the server read %d octets and then %v", n, err)
	}
}

// An error can come when the whole body has gone out and the upload has not said so
// yet. The stop then changes nothing, and TLS must send the next request.
func TestStopOfACompleteUploadKeepsTheConnection(t *testing.T) {
	client, _, peer, upstream := newTunnelTestConnections(t, "tls")
	transport := peer.(*upstreamTLSConn).transport
	u := startUpload(client, newHeadReader(client), newResponseConn(peer, 0), false, func() error {
		for !transport.keeps.Load() { // the stop has begun
			time.Sleep(time.Millisecond)
		}
		return nil
	})
	if err := u.stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(peer, "next"); err != nil {
		t.Fatalf("the next request: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(upstream, got); err != nil || string(got) != "next" {
		t.Errorf("the server got %q, %v", got, err)
	}
}

// blockedEnd is a connection whose end of the request blocks until release.
type blockedEnd struct {
	net.Conn
	begun, release chan struct{}
}

func (c blockedEnd) CloseWrite() error {
	close(c.begun)
	<-c.release
	return nil
}

// A read that is under way gets the answer although the end of the request
// blocks. The end comes after half of the response timeout, the answer later.
func TestReadGoesOnBesideABlockedEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, peer := net.Pipe()
		conn := blockedEnd{server, make(chan struct{}), make(chan struct{})}
		u := &upload{server: newResponseConn(conn, 400*time.Millisecond)}
		u.server.onPause = u.endRequest
		go func() {
			time.Sleep(300 * time.Millisecond)
			_, _ = peer.Write([]byte("x"))
		}()
		if n, err := u.server.Read(make([]byte, 1)); n != 1 || err != nil {
			t.Errorf("read %d, %v", n, err)
		}
		select {
		case <-conn.begun:
		default:
			t.Error("the request did not begin to end")
		}
		close(conn.release)
		_, _ = server.Close(), peer.Close()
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
			writePostHead(t, client, host, int64(len(body)))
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
		writePostHead(t, client, host, int64(len(body)))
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
			writePostHead(t, client, host, int64(size))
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

// A server may end its own side after a success and still read. When it has
// gone, the upload of a silent client ends too and gives its place back.
func TestUploadAfterTheServerEndsASuccess(t *testing.T) {
	const body = "the rest of the body"
	for _, reads := range []bool{true, false} {
		t.Run(fmt.Sprintf("reads=%t", reads), func(t *testing.T) {
			// The routes run at the same time, so each server has a channel of its
			// own. A route that took another one's result would end early and
			// close its server in the middle of the body.
			var servers sync.Map
			received := func(addr string) chan string {
				ch, _ := servers.LoadOrStore(addr, make(chan string, 1))
				return ch.(chan string)
			}
			serve := func(conn net.Conn, br *bufio.Reader, _ *http.Request) bool {
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ndone")
				_ = closeWrite(conn)
				got := make([]byte, len(body))
				n, _ := io.ReadFull(br, got)
				received(conn.LocalAddr().String()) <- string(got[:n])
				return false
			}
			runUploads(t, 0, true, serve, func(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
				writePostHead(t, client, host, int64(len(body)))
				_, _ = io.WriteString(client, body[:1])
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || string(got) != "done" {
					t.Fatalf("answer %q, %v", got, err)
				}
				want, limit := body[:1], lingerTimeout+2*time.Second
				if reads {
					want, limit = body, time.Second
					_, _ = io.WriteString(client, body[1:])
				}
				select {
				case got := <-received(host):
					if got != want {
						t.Errorf("the server got %q, want %q", got, want)
					}
				case <-time.After(limit):
					t.Error("the upload goes on without a server")
				}
			})
		})
	}
}

// A client may end its side in the middle of the body and still read. The
// server must learn that no more will come, and the client gets all it sends.
func TestUploadCutByTheClientKeepsTheAnswer(t *testing.T) {
	serve := func(conn net.Conn, br *bufio.Reader, _ *http.Request) bool {
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabc")
		_, _ = io.Copy(io.Discard, br) // ends with the upload
		_, _ = io.WriteString(conn, "def")
		return false
	}
	forEachUpload(t, 0, serve, func(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
		writePostHead(t, client, host, 1<<20)
		_, _ = client.Write(make([]byte, 8<<10))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		got := make([]byte, 6)
		if _, err := io.ReadFull(resp.Body, got[:3]); err != nil {
			t.Fatal(err)
		}
		if err := closeWrite(client); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(resp.Body, got[3:]); err != nil || string(got) != "abcdef" {
			t.Fatalf("answer %q, %v", got, err)
		}
		if _, err := br.ReadByte(); err != io.EOF {
			t.Fatalf("the connection stays open after half a request: %v", err)
		}
	})
}

// A 407 decides the outcome even if the server closed during the upload.
func TestUploadCutByA407(t *testing.T) {
	serve := func(conn net.Conn, _ *bufio.Reader, _ *http.Request) bool {
		// The head needs more than one read. But it has to fit the first ten
		// segments, 14,480 octets: a close with unread data drops what waits.
		_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nX-Pad: "+strings.Repeat("p", 8<<10)+"\r\nContent-Length: 0\r\n\r\n")
		return false
	}
	for range 5 {
		forEachUpload(t, 0, serve, func(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
			if strings.Contains(t.Name(), "/direct") {
				t.Skip("no proxy authentication on this route")
			}
			go func() {
				writePostHead(t, client, host, 8<<20)
				_, _ = client.Write(make([]byte, 8<<20))
			}()
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if status := resp.Header.Get(headerProxyStatus); resp.StatusCode != 502 || !strings.Contains(status, "received-status=407") {
				t.Fatalf("status %d, Proxy-Status %q", resp.StatusCode, status)
			}
		})
	}
}

// A final answer before the first octet of the body ends an exchange with an
// expectation, whether or not the server has asked for the body.
func TestUploadNotBegunAfterContinue(t *testing.T) {
	serve := func(conn net.Conn, br *bufio.Reader, _ *http.Request) bool {
		_, _ = io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 5\r\n\r\nmoved")
		_, _ = io.Copy(io.Discard, br)
		return false
	}
	forEachUpload(t, 0, serve, func(t *testing.T, client net.Conn, br *bufio.Reader, host string) {
		_, _ = fmt.Fprintf(client, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n", host, host)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 100 {
			t.Fatalf("no 100 (Continue): %v, %v", resp, err)
		}
		_ = resp.Body.Close()
		if got, _ := pipelineResponse(t, br, http.MethodPost, 302, "", true); got != "moved" {
			t.Fatalf("answer %q", got)
		}
	})
}

// HTTP-14 asks what the proxy has taken from the client, whether or not the
// server took it too.
func TestFastBodyCountsWhatTheClientSent(t *testing.T) {
	pair := func() (net.Conn, net.Conn) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()
		a, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		b, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = a.Close(), b.Close() })
		return a, b
	}
	for _, size := range []int{5, 32 << 20} { // the larger one is spliced
		client, clientSide := pair()
		_, serverSide := pair()
		server := newResponseConn(serverSide, 0)
		if size == 5 {
			_ = server.SetWriteDeadline(time.Now())
		} else {
			_ = server.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		}
		go func() {
			_, _ = client.Write(make([]byte, size))
			_ = client.Close()
		}()
		s := &ClientSession{conn: clientSide, reqReader: newHeadReader(clientSide), proxyConn: server}
		unread, err := s.sendFastBody(int64(size))
		if err == nil {
			t.Fatal("the server took a body that it does not read")
		}
		if left, err := io.Copy(io.Discard, s.reqReader); err != nil || left != unread || size == 5 && left != 0 {
			t.Errorf("%d of %d octets unread, %d reported, %v", left, size, unread, err)
		}
	}
}
