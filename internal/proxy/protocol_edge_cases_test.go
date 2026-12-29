package proxy

// Acceptance tests for GitHub issue #127.

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

// RFC 9110 §10.1.1: a proxy forwards Expect: 100-continue to an HTTP/1.1 upstream.
func TestF1_ExpectHeaderForwarded(t *testing.T) {
	tests := []struct {
		name        string
		expectValue string
	}{
		{"lowercase", "100-continue"},
		{"mixed case", "100-Continue"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body := "hello"
			raw := "POST http://example.com/upload HTTP/1.1\r\n" +
				"Host: example.com\r\n" +
				"Content-Type: application/octet-stream\r\n" +
				fmt.Sprintf("Content-Length: %d\r\n", len(body)) +
				fmt.Sprintf("Expect: %s\r\n", tc.expectValue) +
				"\r\n" +
				body

			resp, reqs := proxyRawRoundTrip(t, raw)
			defer func() { _ = resp.Body.Close() }()
			assertStatusCode(t, resp, http.StatusOK)

			if len(reqs) != 1 {
				t.Fatalf("upstream received %d requests, want 1", len(reqs))
			}

			// Header value comparison is case-insensitive per RFC 9110 §10.1.1.
			if got := reqs[0].Header.Get("Expect"); !strings.EqualFold(got, "100-continue") {
				t.Errorf("upstream Expect header: want %q (case-insensitive), got %q", "100-continue", got)
			}
		})
	}
}

func TestF1_ExpectHeaderNotAddedWhenAbsent(t *testing.T) {
	upReq := proxyRoundTrip(t, http.Header{})
	assertHeaderAbsent(t, upReq.Header, "Expect")
}

// RFC 9110 §15.2: a proxy forwards 1xx responses it did not request, except to
// HTTP/1.0 clients. Go's http.ReadResponse returns a 1xx as a bodyless response,
// and Response.Write cannot emit a bare 1xx, so the origin is raw TCP.
// clientMessage keeps every response field; RFC 9110 §7.6.3 requires Via on every
// forwarded response, interim ones included.
type clientMessage struct {
	statusCode int
	header     http.Header
	body       string
}

func forwardRequest(direct bool, origin, method, path, proto, body string) string {
	authority := "example.test"
	if direct {
		authority = origin
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s http://%s%s %s\r\nHost: %s\r\n", method, authority, path, proto, authority)
	if body != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\nExpect: 100-continue\r\n", len(body))
	}
	b.WriteString("\r\n")
	b.WriteString(body)
	return b.String()
}

func startRawInterimOrigin(t *testing.T, interim string, final func(*http.Request) string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen interim origin: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, aerr := l.Accept()
			if aerr != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				for {
					req, rerr := http.ReadRequest(br)
					if rerr != nil {
						return
					}
					_, _ = io.Copy(io.Discard, req.Body)
					_, _ = io.WriteString(conn, interim+final(req))
				}
			}()
		}
	}()
	return l.Addr().String()
}

func startInterimOrigin(t *testing.T, interim string) string {
	t.Helper()
	return startRawInterimOrigin(t, interim, func(req *http.Request) string {
		p := req.URL.Path
		return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(p), p)
	})
}

func startBodylessInterimOrigin(t *testing.T, interim string) string {
	t.Helper()
	return startRawInterimOrigin(t, interim, func(req *http.Request) string {
		return "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Request-Path: " + req.URL.Path + "\r\n\r\n"
	})
}

func startInterimProxy(t *testing.T, origin string, direct bool) string {
	t.Helper()
	proxy := NewProxyUnderTest(t, origin)
	if direct {
		proxy.SetNoProxy(NewNoProxyMatcher("127.0.0.1"))
	}
	t.Cleanup(proxy.Close)
	return proxy.Addr()
}

func readThroughFinal(t *testing.T, conn net.Conn, br *bufio.Reader) []clientMessage {
	t.Helper()
	const maxInterim = 4
	msgs := make([]clientMessage, 0, 2)
	for range maxInterim + 1 {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read response %d (received %v so far): %v", len(msgs)+1, msgs, err)
		}
		body, berr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if berr != nil {
			t.Fatalf("read body of %s: %v", resp.Status, berr)
		}
		msgs = append(msgs, clientMessage{statusCode: resp.StatusCode, header: resp.Header, body: string(body)})
		if resp.StatusCode >= 200 {
			return msgs
		}
	}
	t.Fatalf("no final response after %d interim responses: %v", maxInterim, msgs)
	return nil
}

var interimPaths = []struct {
	name   string
	direct bool
}{
	{"upstream", false},
	{"noproxy direct", true},
}

// RFC 9110 §10.1.1: a client may withhold its body until 100 Continue.
func TestF2_ExpectContinueBeforeUpload(t *testing.T) {
	for _, path := range interimPaths {
		for _, tc := range []struct {
			name        string
			chunked     bool
			reject      bool
			expectValue string
		}{
			{name: "content length"},
			{name: "chunked", chunked: true},
			{name: "early final", reject: true},
			{name: "expect list", expectValue: "100-continue, 100-continue"},
			{name: "multiple expect fields", expectValue: "other-expectation\r\nExpect: other,\t100-Continue \t"},
		} {
			t.Run(path.name+"/"+tc.name, func(t *testing.T) {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = listener.Close() })
				responseSent := make(chan error, 1)
				endpointErr := make(chan error, 1)
				go func() {
					conn, err := listener.Accept()
					if err != nil {
						responseSent <- err
						return
					}
					defer func() { _ = conn.Close() }()
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					req, err := http.ReadRequest(bufio.NewReader(conn))
					if err != nil {
						responseSent <- err
						return
					}
					if tc.reject {
						_, err = io.WriteString(conn, "HTTP/1.1 417 Expectation Failed\r\nContent-Length: 6\r\n\r\ndenied")
						responseSent <- err
						endpointErr <- err
						return
					}
					if _, err = io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
						responseSent <- err
						return
					}
					responseSent <- nil
					body, err := io.ReadAll(req.Body)
					_ = req.Body.Close()
					if err == nil {
						_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
					}
					endpointErr <- err
				}()

				origin := listener.Addr().String()
				proxyAddr := startInterimProxy(t, origin, path.direct)
				conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				const body = "hello upload"
				raw := forwardRequest(path.direct, origin, "POST", "/upload", "HTTP/1.1", body)
				headers := strings.TrimSuffix(raw, body)
				payload := body
				if tc.chunked {
					headers = strings.Replace(headers, fmt.Sprintf("Content-Length: %d", len(body)), "Transfer-Encoding: chunked", 1)
					headers = strings.Replace(headers, "100-continue", "100-Continue", 1)
					payload = fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(body), body)
				}
				if tc.expectValue != "" {
					headers = strings.Replace(headers, "100-continue", tc.expectValue, 1)
				}
				if _, err := io.WriteString(conn, headers); err != nil {
					t.Fatal(err)
				}
				select {
				case err := <-responseSent:
					if err != nil {
						t.Fatalf("endpoint failed before sending response: %v", err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("endpoint did not receive request headers")
				}
				reader := bufio.NewReader(conn)
				if tc.reject {
					messages := readThroughFinal(t, conn, reader)
					if len(messages) != 1 || messages[0].statusCode != http.StatusExpectationFailed || messages[0].body != "denied" {
						t.Fatalf("early final response must arrive without uploading: %v", messages)
					}
					if _, err := reader.ReadByte(); err != io.EOF {
						t.Fatalf("incomplete upload connection must close: %v", err)
					}
					if err := <-endpointErr; err != nil {
						t.Fatal(err)
					}
					return
				}
				resp, err := http.ReadResponse(reader, nil)
				if err != nil {
					t.Fatalf("endpoint sent 100, but waiting client received no permission to upload: %v", err)
				}
				_ = resp.Body.Close()
				assertStatusCode(t, resp, http.StatusContinue)
				if _, err := io.WriteString(conn, payload); err != nil {
					t.Fatal(err)
				}
				messages := readThroughFinal(t, conn, reader)
				if len(messages) != 1 || messages[0].statusCode != http.StatusOK || messages[0].body != body {
					t.Fatalf("final response must echo complete upload: %v", messages)
				}
				if err := <-endpointErr; err != nil {
					t.Fatalf("endpoint upload failed: %v", err)
				}
			})
		}
	}
}

func TestF2_InterimResponsesRelayedBeforeFinal(t *testing.T) {
	tests := []struct {
		name         string
		interim      string
		wantInterims []int
	}{
		{
			name:         "100 Continue",
			interim:      "HTTP/1.1 100 Continue\r\n\r\n",
			wantInterims: []int{100},
		},
		{
			name:         "103 Early Hints",
			interim:      "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n",
			wantInterims: []int{103},
		},
		{
			name:         "two interim responses",
			interim:      "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n",
			wantInterims: []int{100, 103},
		},
	}

	for _, path := range interimPaths {
		for _, tc := range tests {
			t.Run(path.name+"/"+tc.name, func(t *testing.T) {
				origin := startInterimOrigin(t, tc.interim)
				proxyAddr := startInterimProxy(t, origin, path.direct)
				conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
				if err != nil {
					t.Fatalf("dial proxy: %v", err)
				}
				defer func() { _ = conn.Close() }()
				if _, werr := io.WriteString(conn, forwardRequest(path.direct, origin, "POST", "/upload", "HTTP/1.1", "hello")); werr != nil {
					t.Fatalf("write request: %v", werr)
				}

				msgs := readThroughFinal(t, conn, bufio.NewReader(conn))
				if len(msgs) != len(tc.wantInterims)+1 {
					t.Fatalf("client received %d responses, want %d interim + 1 final: %v", len(msgs), len(tc.wantInterims), msgs)
				}
				for i, want := range tc.wantInterims {
					if msgs[i].statusCode != want {
						t.Errorf("response %d: want interim status %d, got %d", i, want, msgs[i].statusCode)
					}
					if via := msgs[i].header.Get("Via"); !strings.Contains(via, testPseudonym) {
						t.Errorf("interim response %d: want Via containing %q, got %q", i, testPseudonym, via)
					}
				}
				last := msgs[len(msgs)-1]
				if last.statusCode != http.StatusOK {
					t.Errorf("final response: want 200, got %d", last.statusCode)
				}
				if last.body != "/upload" {
					t.Errorf("final response body: want %q, got %q", "/upload", last.body)
				}
			})
		}
	}
}

func TestF2_InterimResponsesHaveNoBodyFraming(t *testing.T) {
	const interim = "HTTP/1.1 100 Continue\r\n\r\n" +
		"HTTP/1.1 102 Processing\r\n\r\n" +
		"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n" +
		"HTTP/1.1 199 Custom\r\n\r\n"
	for _, path := range interimPaths {
		for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
			t.Run(path.name+"/"+method, func(t *testing.T) {
				origin := startBodylessInterimOrigin(t, interim)
				proxyAddr := startInterimProxy(t, origin, path.direct)
				conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
				if err != nil {
					t.Fatalf("dial proxy: %v", err)
				}
				defer func() { _ = conn.Close() }()
				body := ""
				if method == "POST" || method == "PUT" || method == "PATCH" {
					body = "hello"
				}
				if _, err := io.WriteString(conn, forwardRequest(path.direct, origin, method, "/upload", "HTTP/1.1", body)); err != nil {
					t.Fatalf("write request: %v", err)
				}
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)
				reader := textproto.NewReader(br)
				for _, wantStatus := range []string{"100 Continue", "102 Processing", "103 Early Hints", "199 Custom"} {
					status, err := reader.ReadLine()
					if err != nil {
						t.Fatalf("read interim status: %v", err)
					}
					if status != "HTTP/1.1 "+wantStatus {
						t.Fatalf("interim status: got %q, want %q", status, "HTTP/1.1 "+wantStatus)
					}
					header, err := reader.ReadMIMEHeader()
					if err != nil {
						t.Fatalf("read interim headers: %v", err)
					}
					for _, name := range []string{"Content-Length", "Transfer-Encoding", "Trailer"} {
						if values, ok := header[name]; ok {
							t.Errorf("%s: forbidden interim framing %s: %v (RFC 9110 section 8.6; RFC 9112 sections 6.1, 6.3)", status, name, values)
						}
					}
					if via := header.Get("Via"); !strings.Contains(via, testPseudonym) {
						t.Errorf("%s: missing proxy Via: %q", status, via)
					}
					if wantStatus == "103 Early Hints" && header.Get("Link") != "</style.css>; rel=preload" {
						t.Errorf("Early Hints Link: got %q", header.Get("Link"))
					}
				}
				msgs := readThroughFinal(t, conn, br)
				if len(msgs) != 1 || msgs[0].statusCode != http.StatusOK || msgs[0].header.Get("X-Request-Path") != "/upload" {
					t.Fatalf("final response: got %v, want one 200 for /upload", msgs)
				}
			})
		}
	}
}

func TestF2_InterimResponsesDroppedForHTTP10Client(t *testing.T) {
	for _, path := range interimPaths {
		t.Run(path.name, func(t *testing.T) {
			const interim = "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"
			origin := startInterimOrigin(t, interim)
			proxyAddr := startInterimProxy(t, origin, path.direct)
			conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer func() { _ = conn.Close() }()
			if _, werr := io.WriteString(conn, forwardRequest(path.direct, origin, "GET", "/page", "HTTP/1.0", "")); werr != nil {
				t.Fatalf("write request: %v", werr)
			}

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			raw, _ := io.ReadAll(conn)
			got := string(raw)
			if strings.Contains(got, "Early Hints") {
				t.Errorf("HTTP/1.0 client received an interim response: %q", got)
			}
			if !strings.HasPrefix(got, "HTTP/1.1 200 OK\r\n") {
				t.Fatalf("HTTP/1.0 client response: want a 200 OK status line first, got %q", got)
			}
			if !strings.HasSuffix(got, "/page") {
				t.Errorf("HTTP/1.0 client response body: want %q at the end, got %q", "/page", got)
			}
		})
	}
}

func TestF2_EachRequestGetsOwnFinalResponse(t *testing.T) {
	for _, path := range interimPaths {
		for _, tc := range []struct {
			name      string
			interim   string
			pipelined bool
		}{
			{"sequential interim", "HTTP/1.1 100 Continue\r\n\r\n", false},
			{"pipelined interim", "HTTP/1.1 100 Continue\r\n\r\n", true},
			{"sequential final only", "", false},
			{"pipelined final only", "", true},
		} {
			t.Run(path.name+"/"+tc.name, func(t *testing.T) {
				origin := startInterimOrigin(t, tc.interim)
				proxyAddr := startInterimProxy(t, origin, path.direct)
				conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
				if err != nil {
					t.Fatalf("dial proxy: %v", err)
				}
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				paths := []string{"/first", "/second"}
				if tc.pipelined {
					var requests strings.Builder
					for _, wantPath := range paths {
						requests.WriteString(forwardRequest(path.direct, origin, "GET", wantPath, "HTTP/1.1", ""))
					}
					if _, werr := io.WriteString(conn, requests.String()); werr != nil {
						t.Fatalf("write pipelined requests: %v", werr)
					}
				}

				for _, wantPath := range paths {
					if !tc.pipelined {
						if _, werr := io.WriteString(conn, forwardRequest(path.direct, origin, "GET", wantPath, "HTTP/1.1", "")); werr != nil {
							t.Fatalf("write request %s: %v", wantPath, werr)
						}
					}
					msgs := readThroughFinal(t, conn, br)
					last := msgs[len(msgs)-1]
					if last.statusCode != http.StatusOK {
						t.Errorf("request %s: want final 200, got %d", wantPath, last.statusCode)
					}
					if got := last.body; got != wantPath {
						t.Errorf("request %s was answered by the final response for %q", wantPath, got)
					}
				}
			})
		}
	}
}

// RFC 9110 §7.6.2: decrement Max-Forwards for TRACE/OPTIONS; at zero respond locally.
func TestG1_MaxForwards_Table(t *testing.T) {
	tests := []struct {
		name         string
		method       string
		maxForwards  string
		wantUpstream bool
		wantMF       string
	}{
		{
			name:         "TRACE MF=0 handled locally",
			method:       "TRACE",
			maxForwards:  "0",
			wantUpstream: false,
		},
		{
			name:         "OPTIONS MF=0 handled locally",
			method:       "OPTIONS",
			maxForwards:  "0",
			wantUpstream: false,
		},
		{
			name:         "TRACE MF=1 decremented to 0 and forwarded",
			method:       "TRACE",
			maxForwards:  "1",
			wantUpstream: true,
			wantMF:       "0",
		},
		{
			name:         "OPTIONS MF=3 decremented to 2 and forwarded",
			method:       "OPTIONS",
			maxForwards:  "3",
			wantUpstream: true,
			wantMF:       "2",
		},
		{
			name:         "GET MF=5 not decremented",
			method:       "GET",
			maxForwards:  "5",
			wantUpstream: true,
			wantMF:       "5",
		},
		{
			name:         "TRACE absent MF not added",
			method:       "TRACE",
			maxForwards:  "",
			wantUpstream: true,
			wantMF:       "",
		},
		{
			name:         "TRACE invalid MF forwarded unmodified",
			method:       "TRACE",
			maxForwards:  "not-a-number",
			wantUpstream: true,
			wantMF:       "not-a-number",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mfLine := ""
			if tc.maxForwards != "" {
				mfLine = fmt.Sprintf("Max-Forwards: %s\r\n", tc.maxForwards)
			}
			raw := fmt.Sprintf("%s http://example.com/ HTTP/1.1\r\nHost: example.com\r\n%s\r\n",
				tc.method, mfLine)

			resp, reqs := proxyRawRoundTrip(t, raw)
			defer func() { _ = resp.Body.Close() }()
			assertStatusCode(t, resp, http.StatusOK)

			if tc.wantUpstream {
				if len(reqs) != 1 {
					t.Fatalf("upstream received %d requests, want 1", len(reqs))
				}
				if tc.wantMF == "" {
					assertHeaderAbsent(t, reqs[0].Header, headerMaxForwards)
				} else if got := reqs[0].Header.Get(headerMaxForwards); got != tc.wantMF {
					t.Errorf("upstream Max-Forwards: want %q, got %q", tc.wantMF, got)
				}
			} else {
				if len(reqs) != 0 {
					t.Errorf("upstream received %d requests, want 0 (should be handled locally)", len(reqs))
				}
				// TRACE echoes the received head. OPTIONS has no body.
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("read body: %v", err)
				}
				want := ""
				if tc.method == "TRACE" {
					want = raw
				}
				if string(body) != want {
					t.Errorf("body %q, want %q", body, want)
				}
				// RFC 9110 §9.3.7, §10.1.1; RFC 5789 §3.1: a literal pins the Allow set.
				if tc.method == "OPTIONS" {
					const wantAllow = "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS, TRACE, CONNECT"
					if allow := resp.Header.Get(headerAllow); allow != wantAllow {
						t.Errorf("OPTIONS MF=0 Allow header = %q, want %q", allow, wantAllow)
					}
				}
			}
		})
	}
}

// RFC 9112 §9.3, §9.6: close after an HTTP/1.0 response and a Connection: close.
func TestI1I2_ConnectionClosedAfterResponse(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{
			name: "HTTP/1.0 connection closed (I1)",
			raw: "GET http://example.com/ HTTP/1.0\r\n" +
				"Host: example.com\r\n" +
				"\r\n",
		},
		{
			// RFC 9112 §9.3: Connection: Keep-Alive does not override the HTTP/1.0 close.
			name: "HTTP/1.0 with Connection: Keep-Alive still closed (I1)",
			raw: "GET http://example.com/ HTTP/1.0\r\n" +
				"Host: example.com\r\n" +
				"Connection: Keep-Alive\r\n" +
				"\r\n",
		},
		{
			name: "Connection: close honored (I2)",
			raw: "GET http://example.com/ HTTP/1.1\r\n" +
				"Host: example.com\r\n" +
				"Connection: close\r\n" +
				"\r\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upstream := NewMockUpstreamProxy(t, nil)
			t.Cleanup(upstream.Close)

			proxy := NewProxyUnderTest(t, upstream.Addr())
			t.Cleanup(proxy.Close)

			conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			t.Cleanup(func() { _ = conn.Close() })

			if _, err := conn.Write([]byte(tc.raw)); err != nil {
				t.Fatalf("write raw request: %v", err)
			}

			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			assertStatusCode(t, resp, http.StatusOK)
			_, _ = io.Copy(io.Discard, resp.Body)

			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 1)
			n, readErr := conn.Read(buf)
			if n > 0 {
				t.Errorf("expected connection closed after response, got %d bytes: %q", n, buf[:n])
			}
			if readErr == nil {
				t.Error("expected error reading from closed connection, got nil")
			}
		})
	}
}

// RFC 8470 §5.1: intermediaries must not remove Early-Data.
func TestN2_EarlyData_ForwardedToUpstream(t *testing.T) {
	assertHeaderAbsent(t, proxyRoundTrip(t, http.Header{}).Header, "Early-Data")
	upReq := proxyRoundTrip(t, http.Header{
		"Early-Data": {"1"},
	})

	assertHeaderPresent(t, upReq.Header, "Early-Data", "1")
}

func TestI1I2_ConcurrentConnectionsClosed(t *testing.T) {
	upstream := NewMockUpstreamProxy(t, nil)
	t.Cleanup(upstream.Close)

	proxy := NewProxyUnderTest(t, upstream.Addr())
	t.Cleanup(proxy.Close)

	const numClients = 10
	var wg sync.WaitGroup
	errs := make(chan error, numClients)

	for i := range numClients {
		wg.Go(func() {
			conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
			if err != nil {
				errs <- fmt.Errorf("client %d: dial: %w", i, err)
				return
			}
			defer func() { _ = conn.Close() }()

			raw := fmt.Sprintf("GET http://example.com/concurrent/%d HTTP/1.0\r\nHost: example.com\r\n\r\n", i)
			if _, writeErr := conn.Write([]byte(raw)); writeErr != nil {
				errs <- fmt.Errorf("client %d: write: %w", i, writeErr)
				return
			}

			resp, readErr := http.ReadResponse(bufio.NewReader(conn), nil)
			if readErr != nil {
				errs <- fmt.Errorf("client %d: read response: %w", i, readErr)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				errs <- fmt.Errorf("client %d: want 200 OK, got %d", i, resp.StatusCode)
				return
			}

			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 1)
			n, connErr := conn.Read(buf)
			if n > 0 || connErr == nil {
				errs <- fmt.Errorf("client %d: expected closed connection, got %d bytes, err=%w", i, n, connErr)
			}
		})
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
