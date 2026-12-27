package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Every case pipelines a GET. Reading it back detects stray bytes after a
// HEAD error as well as an accidental close. On refusal we require EOF instead.
func pipelineAfter(t *testing.T, origin string, direct bool, method, fieldsAndBody string) *bufio.Reader {
	t.Helper()
	cfg := defaultTestConfig(origin, &stubTokenProvider{token: "test-token"})
	host := "example.test"
	if direct {
		cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
		host = origin
	}
	addr, _, _ := startServeForTest(t, cfg, time.Second)
	client := dialRawClient(t, addr)
	_, err := fmt.Fprintf(client, "%s http://%s/one HTTP/1.1\r\nHost: %s\r\n%sGET http://%s/two HTTP/1.1\r\nHost: %s\r\n\r\n", method, host, host, fieldsAndBody, host, host)
	if err != nil {
		t.Fatal(err)
	}
	return bufio.NewReader(client)
}

func pipelineResponse(t *testing.T, br *bufio.Reader, method string, status int, errorType string, closeConn bool) (string, int64) {
	t.Helper()
	r, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != status || r.Close != closeConn {
		t.Fatalf("%s: got %d, close=%v, want %d, close=%v", method, r.StatusCode, r.Close, status, closeConn)
	}
	if errorType != "" && r.Header.Get(headerProxyStatus) != proxyStatusPrefix+errorType {
		t.Fatalf("Proxy-Status = %q, want %s", r.Header.Get(headerProxyStatus), errorType)
	}
	if method == http.MethodHead && len(body) != 0 {
		t.Fatalf("HEAD body %q", body)
	}
	if closeConn {
		if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
			t.Fatalf("want EOF after close, got %v", err)
		}
	}
	return string(body), r.ContentLength
}

func TestHTTP14LocalErrorPipelinedReuse(t *testing.T) {
	for _, direct := range []bool{false, true} {
		for _, tc := range []struct {
			name, method, fieldsAndBody, wantBody string
			interim                               bool
		}{
			{"GET", "GET", "\r\n", "", false},
			{"HEAD", "HEAD", "\r\n", "", false},
			{"fixed", "POST", "Content-Length: 5\r\n\r\nhello", "hello", false},
			{"chunked", "POST", "Transfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n5\r\nhello\r\n0\r\nX-End: yes\r\n\r\n", "hello", false},
			{"prior interim", "GET", "\r\n", "", true},
		} {
			t.Run(fmt.Sprintf("%s/direct=%t", tc.name, direct), func(t *testing.T) {
				var conns atomic.Int64
				srv := startRawTCPServer(t, func(conn net.Conn) {
					n := conns.Add(1)
					req, err := http.ReadRequest(bufio.NewReader(conn))
					if err != nil {
						t.Error(err)
						return
					}
					body, err := io.ReadAll(req.Body)
					_ = req.Body.Close()
					if err != nil {
						t.Error(err)
						return
					}
					if n == 1 {
						if req.Method != tc.method || req.URL.Path != "/one" || string(body) != tc.wantBody {
							t.Errorf("first request: %s %s %q", req.Method, req.URL.Path, body)
						}
						if tc.interim {
							_, _ = io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\n\r\n")
						} else {
							_, _ = io.WriteString(conn, "not HTTP\r\n\r\n")
						}
						return
					}
					if req.Method != "GET" || req.URL.Path != "/two" {
						t.Errorf("second request: %s %s", req.Method, req.URL.Path)
					}
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
				})
				br := pipelineAfter(t, srv.Addr(), direct, tc.method, tc.fieldsAndBody)
				if tc.interim {
					pipelineResponse(t, br, "GET", 103, "", false)
					pipelineResponse(t, br, "GET", 502, errorTypeConnectionTerminated, true)
					if conns.Load() != 1 {
						t.Error("request followed a close")
					}
					return
				}
				want := errUnparseableResponse.body()
				if direct {
					want = strings.ReplaceAll(want, "upstream proxy", "target")
				}
				got, length := pipelineResponse(t, br, tc.method, 502, errorTypeHTTPProtocolError, false)
				if length != int64(len(want)) {
					t.Errorf("error Content-Length = %d, want %d", length, len(want))
				}
				if tc.method != "HEAD" && got != want {
					t.Errorf("error body = %q, want %q", got, want)
				}
				if second, _ := pipelineResponse(t, br, "GET", 200, "", false); second != "second" || conns.Load() != 2 {
					t.Errorf("second body %q, connections %d", second, conns.Load())
				}
			})
		}
	}
}

func TestHTTP14PipelinedReuseAfterDialFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := ln.Addr().String()
	_ = ln.Close()
	for _, direct := range []bool{false, true} {
		for _, tc := range []struct {
			name, method, fieldsAndBody string
			unconsumed                  bool
		}{
			{"empty", "GET", "\r\n", false},
			{"fixed", "POST", "Content-Length: 5\r\n\r\nhe", true},
			{"chunked", "POST", "Transfer-Encoding: chunked\r\n\r\n5\r\nhe", true},
		} {
			t.Run(fmt.Sprintf("%s/direct=%t", tc.name, direct), func(t *testing.T) {
				br := pipelineAfter(t, refused, direct, tc.method, tc.fieldsAndBody)
				want := errConnectionRefused.body()
				if direct {
					want = strings.ReplaceAll(want, "upstream proxy", "target")
				}
				if body, _ := pipelineResponse(t, br, tc.method, 502, errorTypeConnectionRefused, tc.unconsumed); body != want {
					t.Errorf("body %q, want %q", body, want)
				}
				if !tc.unconsumed {
					if body, _ := pipelineResponse(t, br, "GET", 502, errorTypeConnectionRefused, false); body != want {
						t.Errorf("second body %q, want %q", body, want)
					}
				}
			})
		}
	}
}
