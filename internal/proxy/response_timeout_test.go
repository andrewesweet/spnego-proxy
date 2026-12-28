package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	responseTimeoutTest = 500 * time.Millisecond
	responseTimeoutGap  = 100 * time.Millisecond

	responseTimeoutBody = "spnego-proxy error: connection_read_timeout\n\nThe proxy timed out waiting for a response.\n\nSuggested action: Retry the request. If the server is known to be slow to answer, raise -response-timeout.\n"
)

// serverProbeEvent reports that a server saw a request or observed closure.
type serverProbeEvent struct {
	kind string
	err  error
}

// startProbeTCPServer starts a server that reads one request, runs onRequest
// when non-nil, and then waits for the proxy to close the connection.
func startProbeTCPServer(t *testing.T, onRequest func(net.Conn) error) (string, <-chan serverProbeEvent) {
	t.Helper()
	events := make(chan serverProbeEvent, 4)
	srv := startRawTCPServer(t, func(conn net.Conn) {
		br := bufio.NewReader(conn)
		if _, err := http.ReadRequest(br); err != nil {
			events <- serverProbeEvent{kind: "request", err: err}
			return
		}
		events <- serverProbeEvent{kind: "request"}
		if onRequest != nil {
			if err := onRequest(conn); err != nil {
				events <- serverProbeEvent{kind: "send response", err: err}
				return
			}
		}
		_ = conn.SetReadDeadline(time.Now().Add(rawIOTimeout))
		_, err := conn.Read(make([]byte, 1))
		events <- serverProbeEvent{kind: "closed", err: err}
	})
	return srv.Addr(), events
}

// waitForServerClosure asserts that the server saw a request and then saw the
// proxy close the connection rather than time out its read.
func waitForServerClosure(t *testing.T, events <-chan serverProbeEvent) {
	t.Helper()
	sawRequest := false
	deadline := time.After(rawIOTimeout)
	for {
		select {
		case ev := <-events:
			switch ev.kind {
			case "request":
				if ev.err != nil {
					t.Fatalf("server failed to read request: %v", ev.err)
				}
				sawRequest = true
			case "closed":
				if !sawRequest {
					t.Fatal("server connection closed before it read a request")
				}
				if !isExpectedCloseError(ev.err) {
					t.Errorf("server connection was not closed by the proxy: %v", ev.err)
				}
				return
			default:
				t.Fatalf("server %s failed: %v", ev.kind, ev.err)
			}
		case <-deadline:
			if !sawRequest {
				t.Fatal("server did not receive the request within 5s")
			}
			t.Fatal("proxy did not close the server connection within 5s")
		}
	}
}

type timeoutRoute struct {
	name   string
	direct bool
}

func timeoutRoutes() []timeoutRoute {
	return []timeoutRoute{
		{name: "via upstream"},
		{name: "direct noproxy", direct: true},
	}
}

type timeoutTestProxy struct {
	addr     string
	provider *stubTokenProvider
}

func startTimeoutTestProxy(t *testing.T, target string, responseTimeout time.Duration, direct bool) timeoutTestProxy {
	t.Helper()
	provider := &stubTokenProvider{token: "test-token"}
	upstream := target
	if direct {
		upstream = "127.0.0.1:1"
	}
	cfg := defaultTestConfig(upstream, provider)
	cfg.ResponseTimeout = responseTimeout
	if direct {
		cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
	}
	addr, _, _ := startServeForTest(t, cfg, time.Second)
	return timeoutTestProxy{addr: addr, provider: provider}
}

func requestHost(serverAddr string, direct bool) string {
	if direct {
		return serverAddr
	}
	return "example.test"
}

func assertResponseTimeout504(t *testing.T, raw []byte) {
	t.Helper()
	assertExactProxyError(t, raw, http.StatusGatewayTimeout, "spnego-proxy; error=connection_read_timeout", "197", responseTimeoutBody)
}

func readResponseHead(t *testing.T, br *bufio.Reader) (int, http.Header) {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	line = strings.TrimSuffix(line, "\r\n")
	fields := strings.Fields(line)
	if len(fields) < 2 {
		t.Fatalf("malformed status line %q", line)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		t.Fatalf("status code in %q: %v", line, err)
	}
	mime, err := textproto.NewReader(br).ReadMIMEHeader()
	if err != nil {
		t.Fatalf("read response headers: %v", err)
	}
	return code, http.Header(mime)
}

// TestResponseTimeoutSilentServerGet checks that a GET with no answer from a
// silent server or upstream gets 504 and keeps the client connection open.
func TestResponseTimeoutSilentServerGet(t *testing.T) {
	for _, route := range timeoutRoutes() {
		t.Run(route.name, func(t *testing.T) {
			serverAddr, events := startProbeTCPServer(t, nil)
			proxy := startTimeoutTestProxy(t, serverAddr, responseTimeoutTest, route.direct)
			client := dialRawClient(t, proxy.addr)

			writeProxyGet(t, client, requestHost(serverAddr, route.direct), "/")
			assertExactProxyErrorKeepOpen(t, readOneRawResponse(t, bufio.NewReader(client), http.MethodGet), http.StatusGatewayTimeout, "spnego-proxy; error=connection_read_timeout", "197", responseTimeoutBody)
			waitForServerClosure(t, events)
		})
	}
}

// TestResponseTimeoutSilentUpstreamConnect checks that a silent upstream on
// CONNECT gets 504 and keeps the client connection open.
func TestResponseTimeoutSilentUpstreamConnect(t *testing.T) {
	serverAddr, events := startProbeTCPServer(t, nil)
	proxy := startTimeoutTestProxy(t, serverAddr, responseTimeoutTest, false)
	client := dialRawClient(t, proxy.addr)

	writeProxyConnect(t, client, "example.com:443")
	assertResponseTimeout504(t, readAllUntilClose(t, client))
	waitForServerClosure(t, events)
}

// TestResponseTimeoutSteadyBody checks that gaps below the timeout keep a
// response alive for longer than the timeout in total.
func TestResponseTimeoutSteadyBody(t *testing.T) {
	const body = "hello world"
	for _, route := range timeoutRoutes() {
		t.Run(route.name, func(t *testing.T) {
			srv := startRawTCPServer(t, func(conn net.Conn) {
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_ = conn.SetWriteDeadline(time.Now().Add(rawIOTimeout))
				if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n"); err != nil {
					return
				}
				for i := range len(body) {
					time.Sleep(responseTimeoutGap)
					if _, err := conn.Write([]byte{body[i]}); err != nil {
						return
					}
				}
			})
			proxy := startTimeoutTestProxy(t, srv.Addr(), responseTimeoutTest, route.direct)
			client := dialRawClient(t, proxy.addr)

			writeProxyGet(t, client, requestHost(srv.Addr(), route.direct), "/")
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			assertStatusCode(t, resp, http.StatusOK)
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if string(got) != body {
				t.Errorf("body = %q, want %q", got, body)
			}
		})
	}
}

// TestResponseTimeoutStalledBody checks that a stall after the response head
// closes both connections, leaving the client with a truncated body and never
// a second status line, for both Content-Length and chunked framing.
func TestResponseTimeoutStalledBody(t *testing.T) {
	framings := []struct {
		name string
		wire string
	}{
		{
			name: "content-length",
			wire: "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello",
		},
		{
			name: "chunked",
			wire: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
		},
	}
	for _, framing := range framings {
		for _, route := range timeoutRoutes() {
			t.Run(framing.name+"/"+route.name, func(t *testing.T) {
				serverAddr, events := startProbeTCPServer(t, func(conn net.Conn) error {
					_, err := io.WriteString(conn, framing.wire)
					return err
				})
				proxy := startTimeoutTestProxy(t, serverAddr, responseTimeoutTest, route.direct)
				client := dialRawClient(t, proxy.addr)

				writeProxyGet(t, client, requestHost(serverAddr, route.direct), "/")
				br := bufio.NewReader(client)
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatalf("read response head: %v", err)
				}
				defer func() { _ = resp.Body.Close() }()
				assertStatusCode(t, resp, http.StatusOK)
				body, readErr := io.ReadAll(resp.Body)
				if !errors.Is(readErr, io.ErrUnexpectedEOF) {
					t.Errorf("body read error = %v, want io.ErrUnexpectedEOF", readErr)
				}
				if string(body) != "hello" {
					t.Errorf("body = %q, want %q (a second status line must not be appended)", body, "hello")
				}
				if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
					t.Errorf("read after truncated body = %v, want io.EOF", err)
				}
				waitForServerClosure(t, events)
			})
		}
	}
}

// TestResponseTimeoutInterimResponsesRestartWait checks that 103 interim
// responses restart the response wait so the final 200 arrives.
func TestResponseTimeoutInterimResponsesRestartWait(t *testing.T) {
	for _, route := range timeoutRoutes() {
		t.Run(route.name, func(t *testing.T) {
			srv := startRawTCPServer(t, func(conn net.Conn) {
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_ = conn.SetWriteDeadline(time.Now().Add(rawIOTimeout))
				for range 6 {
					time.Sleep(responseTimeoutGap)
					if _, err := io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"); err != nil {
						return
					}
				}
				time.Sleep(responseTimeoutGap)
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			})
			proxy := startTimeoutTestProxy(t, srv.Addr(), responseTimeoutTest, route.direct)
			client := dialRawClient(t, proxy.addr)

			writeProxyGet(t, client, requestHost(srv.Addr(), route.direct), "/")
			br := bufio.NewReader(client)
			for i := range 6 {
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatalf("read interim response %d: %v", i, err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusEarlyHints {
					t.Fatalf("interim response %d status = %d, want 103", i, resp.StatusCode)
				}
			}
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("read final response: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			assertStatusCode(t, resp, http.StatusOK)
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read final body: %v", err)
			}
			if string(body) != "ok" {
				t.Errorf("body = %q, want %q", body, "ok")
			}
		})
	}
}

// TestResponseTimeoutSlowRequestUpload checks that time spent uploading a
// request slower than the timeout does not count, with and without Expect:
// 100-continue.
func TestResponseTimeoutSlowRequestUpload(t *testing.T) {
	const body = "abababababab"
	upload := func(t *testing.T, w io.Writer) {
		t.Helper()
		for range 6 {
			time.Sleep(responseTimeoutGap)
			if _, err := io.WriteString(w, "ab"); err != nil {
				t.Fatalf("write upload chunk: %v", err)
			}
		}
	}
	for _, expectContinue := range []bool{false, true} {
		for _, route := range timeoutRoutes() {
			name := "plain"
			if expectContinue {
				name = "expect-100"
			}
			t.Run(name+"/"+route.name, func(t *testing.T) {
				receivedBody := make(chan string, 1)
				srv := startRawTCPServer(t, func(conn net.Conn) {
					_ = conn.SetDeadline(time.Now().Add(rawIOTimeout))
					br := bufio.NewReader(conn)
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					if expectContinue {
						if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
							return
						}
					}
					got, err := io.ReadAll(req.Body)
					_ = req.Body.Close()
					if err != nil {
						return
					}
					receivedBody <- string(got)
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				})
				proxy := startTimeoutTestProxy(t, srv.Addr(), responseTimeoutTest, route.direct)
				client := dialRawClient(t, proxy.addr)
				host := requestHost(srv.Addr(), route.direct)

				expectHeader := ""
				if expectContinue {
					expectHeader = "Expect: 100-continue\r\n"
				}
				if _, err := fmt.Fprintf(client, "POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n%s\r\n", host, host, len(body), expectHeader); err != nil {
					t.Fatalf("write request head: %v", err)
				}
				br := bufio.NewReader(client)
				if expectContinue {
					resp, err := http.ReadResponse(br, nil)
					if err != nil {
						t.Fatalf("read 100 Continue: %v", err)
					}
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusContinue {
						t.Fatalf("status = %d, want 100", resp.StatusCode)
					}
				}
				upload(t, client)
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatalf("read final response: %v", err)
				}
				defer func() { _ = resp.Body.Close() }()
				assertStatusCode(t, resp, http.StatusOK)
				got, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("read final body: %v", err)
				}
				if string(got) != "ok" {
					t.Errorf("body = %q, want %q", got, "ok")
				}
				select {
				case received := <-receivedBody:
					if received != body {
						t.Errorf("server received body %q, want %q", received, body)
					}
				case <-time.After(rawIOTimeout):
					t.Fatal("server did not receive the request body within 5s")
				}
			})
		}
	}
}

// TestResponseTimeoutSlowClientReader checks that a client that reads slowly
// for longer than the timeout still receives the whole body, even when the
// body is larger than the socket buffers.
func TestResponseTimeoutSlowClientReader(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), (8<<20)/16)
	for _, route := range timeoutRoutes() {
		t.Run(route.name, func(t *testing.T) {
			srv := startRawTCPServer(t, func(conn net.Conn) {
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_ = conn.SetWriteDeadline(time.Now().Add(rawIOTimeout))
				head := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(payload))
				if _, err := io.WriteString(conn, head); err != nil {
					return
				}
				_, _ = conn.Write(payload)
			})
			proxy := startTimeoutTestProxy(t, srv.Addr(), responseTimeoutTest, route.direct)
			client := dialRawClient(t, proxy.addr)
			if tc, ok := client.(*net.TCPConn); ok {
				_ = tc.SetReadBuffer(65536)
			}

			writeProxyGet(t, client, requestHost(srv.Addr(), route.direct), "/")
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("read response head: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			assertStatusCode(t, resp, http.StatusOK)

			var got bytes.Buffer
			buf := make([]byte, 4096)
			for range 6 {
				time.Sleep(responseTimeoutGap)
				n, err := io.ReadFull(resp.Body, buf)
				if err != nil {
					t.Fatalf("slow read after %d bytes: %v", got.Len(), err)
				}
				got.Write(buf[:n])
			}
			if err := client.SetDeadline(time.Now().Add(rawIOTimeout)); err != nil {
				t.Fatalf("reset client deadline: %v", err)
			}
			rest, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read rest of body: %v", err)
			}
			got.Write(rest)
			if !bytes.Equal(got.Bytes(), payload) {
				t.Errorf("body length = %d, want %d matching bytes", got.Len(), len(payload))
			}
		})
	}
}

// TestResponseTimeoutQuietTunnelStaysUsable checks that an established
// CONNECT tunnel quiet for longer than the response timeout stays usable.
func TestResponseTimeoutQuietTunnelStaysUsable(t *testing.T) {
	t.Run("via upstream", func(t *testing.T) {
		upstream := newMockConnectUpstream(t, func(_ context.Context, conn net.Conn) {
			buf := make([]byte, 1024)
			for {
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				if _, err := conn.Write(buf[:n]); err != nil {
					return
				}
			}
		})
		provider := &stubTokenProvider{token: "test-token"}
		cfg := defaultTestConfig(upstream.Addr().String(), provider)
		cfg.ResponseTimeout = responseTimeoutTest
		addr, _, _ := startServeForTest(t, cfg, time.Second)
		client := dialRawClient(t, addr)
		br := bufio.NewReader(client)

		writeProxyConnect(t, client, "example.com:443")
		status, _ := readResponseHead(t, br)
		if status != http.StatusOK {
			t.Fatalf("CONNECT status = %d, want 200", status)
		}
		time.Sleep(2 * responseTimeoutTest)
		if _, err := io.WriteString(client, "ping"); err != nil {
			t.Fatalf("write through tunnel: %v", err)
		}
		echo := make([]byte, 4)
		if _, err := io.ReadFull(br, echo); err != nil {
			t.Fatalf("read echo through tunnel: %v", err)
		}
		if string(echo) != "ping" {
			t.Errorf("echo = %q, want %q", echo, "ping")
		}
	})

	t.Run("direct noproxy", func(t *testing.T) {
		origin := startRawTCPServer(t, func(conn net.Conn) {
			_ = conn.SetDeadline(time.Now().Add(rawIOTimeout))
			buf := make([]byte, 1024)
			for {
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				if _, err := conn.Write(buf[:n]); err != nil {
					return
				}
			}
		})
		provider := &stubTokenProvider{token: "test-token"}
		cfg := defaultTestConfig("127.0.0.1:1", provider)
		cfg.ResponseTimeout = responseTimeoutTest
		cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
		addr, _, _ := startServeForTest(t, cfg, time.Second)
		client := dialRawClient(t, addr)
		br := bufio.NewReader(client)

		writeProxyConnect(t, client, origin.Addr())
		status, _ := readResponseHead(t, br)
		if status != http.StatusOK {
			t.Fatalf("CONNECT status = %d, want 200", status)
		}
		time.Sleep(2 * responseTimeoutTest)
		if _, err := io.WriteString(client, "ping"); err != nil {
			t.Fatalf("write through tunnel: %v", err)
		}
		echo := make([]byte, 4)
		if _, err := io.ReadFull(br, echo); err != nil {
			t.Fatalf("read echo through tunnel: %v", err)
		}
		if string(echo) != "ping" {
			t.Errorf("echo = %q, want %q", echo, "ping")
		}
	})
}

// TestResponseTimeoutZeroDisables checks that a zero response timeout does not
// time out a delayed response.
func TestResponseTimeoutZeroDisables(t *testing.T) {
	for _, route := range timeoutRoutes() {
		t.Run(route.name, func(t *testing.T) {
			srv := startRawTCPServer(t, func(conn net.Conn) {
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				time.Sleep(responseTimeoutTest + 2*responseTimeoutGap)
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			})
			proxy := startTimeoutTestProxy(t, srv.Addr(), 0, route.direct)
			client := dialRawClient(t, proxy.addr)

			writeProxyGet(t, client, requestHost(srv.Addr(), route.direct), "/")
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			assertStatusCode(t, resp, http.StatusOK)
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if string(body) != "ok" {
				t.Errorf("body = %q, want %q", body, "ok")
			}
		})
	}
}

// TestResponseTimeoutKeepAliveIdle checks that an idle gap between two
// requests longer than the response timeout still serves the second request
// on the same upstream connection.
func TestResponseTimeoutKeepAliveIdle(t *testing.T) {
	echo := func(_ int, req *http.Request) string {
		path := req.URL.Path
		return "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(path)) + "\r\n\r\n" + path
	}
	for _, route := range timeoutRoutes() {
		t.Run(route.name, func(t *testing.T) {
			serverAddr, serverReqs := keepAliveUpstream(t, 2, echo)
			proxy := startTimeoutTestProxy(t, serverAddr, responseTimeoutTest, route.direct)
			client := dialRawClient(t, proxy.addr)
			host := requestHost(serverAddr, route.direct)
			br := bufio.NewReader(client)

			writeProxyGet(t, client, host, "/one")
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("read first response: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || string(body) != "/one" {
				t.Fatalf("first response body = %q, err %v; want /one", body, err)
			}

			time.Sleep(2 * responseTimeoutTest)
			if err := client.SetDeadline(time.Now().Add(rawIOTimeout)); err != nil {
				t.Fatalf("reset client deadline: %v", err)
			}
			writeProxyGet(t, client, host, "/two")
			resp, err = http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("read second response after idle gap: %v", err)
			}
			body, err = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || string(body) != "/two" {
				t.Fatalf("second response body = %q, err %v; want /two", body, err)
			}

			for _, want := range []string{"/one", "/two"} {
				if got := singleTestRequest(t, serverReqs, "the server"); got.URL.Path != want {
					t.Errorf("server received path %q, want %q", got.URL.Path, want)
				}
			}
			if !route.direct && proxy.provider.calls.Load() != 1 {
				t.Errorf("GetToken calls = %d, want 1", proxy.provider.calls.Load())
			}
		})
	}
}

// TestResponseTimeoutPartialStatusLine checks that a partial status line
// followed by a stall gets 504 and closes the server connection.
func TestResponseTimeoutPartialStatusLine(t *testing.T) {
	for _, route := range timeoutRoutes() {
		t.Run(route.name, func(t *testing.T) {
			serverAddr, events := startProbeTCPServer(t, func(conn net.Conn) error {
				_, err := io.WriteString(conn, "HTTP/1.1 20")
				return err
			})
			proxy := startTimeoutTestProxy(t, serverAddr, responseTimeoutTest, route.direct)
			client := dialRawClient(t, proxy.addr)

			writeProxyGet(t, client, requestHost(serverAddr, route.direct), "/")
			assertExactProxyErrorKeepOpen(t, readOneRawResponse(t, bufio.NewReader(client), http.MethodGet), http.StatusGatewayTimeout, "spnego-proxy; error=connection_read_timeout", "197", responseTimeoutBody)
			waitForServerClosure(t, events)
		})
	}
}

// TestResponseTimeoutStalledCloseDelimitedBody checks that a stall in a body
// with no length resets the client connection: after an orderly close the client
// would take the message for complete (RFC 9112 §8).
func TestResponseTimeoutStalledCloseDelimitedBody(t *testing.T) {
	for _, route := range timeoutRoutes() {
		t.Run(route.name, func(t *testing.T) {
			serverAddr, events := startProbeTCPServer(t, func(conn net.Conn) error {
				_, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\nhello")
				return err
			})
			proxy := startTimeoutTestProxy(t, serverAddr, responseTimeoutTest, route.direct)
			client := dialRawClient(t, proxy.addr)

			writeProxyGet(t, client, requestHost(serverAddr, route.direct), "/")
			if got, err := io.ReadAll(client); !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("read = %q, %v; want a connection reset", got, err)
			}
			waitForServerClosure(t, events)
		})
	}
}

// TestResponseTimeoutExpectWithoutAnswer checks that a server that never
// answers Expect: 100-continue is timed out while the client holds its body.
func TestResponseTimeoutExpectWithoutAnswer(t *testing.T) {
	for _, route := range timeoutRoutes() {
		t.Run(route.name, func(t *testing.T) {
			serverAddr, events := startProbeTCPServer(t, nil)
			proxy := startTimeoutTestProxy(t, serverAddr, responseTimeoutTest, route.direct)
			client := dialRawClient(t, proxy.addr)

			host := requestHost(serverAddr, route.direct)
			if _, err := fmt.Fprintf(client, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n", host, host); err != nil {
				t.Fatalf("write request head: %v", err)
			}
			assertResponseTimeout504(t, readAllUntilClose(t, client))
			waitForServerClosure(t, events)
		})
	}
}

// TestResponseTimeoutPartialChunkUpload checks that a client that stops in the
// middle of a chunk, after Expect: 100-continue, is not taken for a slow
// server.
func TestResponseTimeoutPartialChunkUpload(t *testing.T) {
	for _, route := range timeoutRoutes() {
		t.Run(route.name, func(t *testing.T) {
			srv := startRawTCPServer(t, func(conn net.Conn) {
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				body, err := io.ReadAll(req.Body)
				if err != nil {
					return
				}
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			})
			proxy := startTimeoutTestProxy(t, srv.Addr(), responseTimeoutTest, route.direct)
			client := dialRawClient(t, proxy.addr)
			host := requestHost(srv.Addr(), route.direct)
			for i, part := range []string{
				fmt.Sprintf("POST http://%s/ HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n", host, host),
				"5\r\nhe",
				"llo\r\n0\r\n\r\n",
			} {
				if i == 2 {
					time.Sleep(2 * responseTimeoutTest)
				}
				if _, err := io.WriteString(client, part); err != nil {
					t.Fatalf("write part %d: %v", i, err)
				}
			}
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			assertStatusCode(t, resp, http.StatusOK)
			if got, err := io.ReadAll(resp.Body); err != nil || string(got) != "hello" {
				t.Errorf("body = %q, %v; want %q", got, err, "hello")
			}
		})
	}
}
