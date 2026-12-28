package proxy

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// TestHeadReaderKeepsStreamAligned reads several responses and trailing
// tunnel bytes from one stream, whatever sizes the bytes arrive in, with a
// head larger than the read buffer in the middle.
func TestHeadReaderKeepsStreamAligned(t *testing.T) {
	big := strings.Repeat("x", 10_000)
	stream := "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none" +
		"HTTP/1.1 200 OK\r\nX-Big: " + big + "\r\nContent-Length: 3\r\n\r\ntwo" +
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nthree\r\n0\r\n\r\n" +
		"HTTP/1.1 101 Switching Protocols\r\nConnection: close,\r\n X-Hop\r\n\r\n" + "tunnel" + big

	readers := map[string]func(io.Reader) io.Reader{
		"whole":       func(r io.Reader) io.Reader { return r },
		"single byte": iotest.OneByteReader,
		"halves":      iotest.HalfReader,
	}
	for name, wrap := range readers {
		t.Run(name, func(t *testing.T) {
			r := newHeadReader(wrap(strings.NewReader(stream)))
			req := &http.Request{Method: http.MethodGet}
			for _, want := range []string{"one", "two", "three", ""} {
				resp, err := r.readResponse(req)
				if err != nil {
					t.Fatalf("read response with body %q: %v", want, err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || string(body) != want {
					t.Fatalf("body = %q, %v; want %q", body, err, want)
				}
				if want == "" && !slices.Equal(resp.Header[headerConnection], []string{"close, X-Hop"}) {
					t.Errorf("Connection = %q, want the unfolded value kept", resp.Header[headerConnection])
				}
			}
			var rest strings.Builder
			if _, err := io.Copy(&rest, r.Reader); err != nil || rest.String() != "tunnel"+big {
				t.Errorf("read %d tunnel bytes, %v; want %d", rest.Len(), err, len("tunnel"+big))
			}
		})
	}
}

// TestHeadReaderRejectsMalformedHeadAtOnce verifies that a peer that sends a
// line that cannot be part of a head, and then stays silent, does not hold the
// reader.
func TestHeadReaderRejectsMalformedHeadAtOnce(t *testing.T) {
	response := func(r *headReader) error {
		resp, err := r.readResponse(&http.Request{Method: http.MethodGet})
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	request := func(r *headReader) error {
		_, err := r.readRequest()
		return err
	}
	tests := []struct {
		name string
		read func(*headReader) error
		sent string
	}{
		{"response not HTTP", response, "THIS IS NOT HTTP\r\n"},
		{"response status", response, "HTTP/1.1 error\r\n"},
		{"response field without colon", response, "HTTP/1.1 200 OK\r\nno colon\r\n"},
		{"invalid name", response, "HTTP/1.1 200 OK\r\nBad\x00Name: x\r\n"},
		{"invalid value", response, "HTTP/1.1 200 OK\r\nX: bad\x00value\r\n"},
		{"response fold first", response, "HTTP/1.1 200 OK\r\n fold: x\r\n"},
		{"request not HTTP", request, "THIS IS NOT HTTP\r\n"},
		{"request without target", request, "GET  HTTP/1.1\r\n"},
		{"request version", request, "GET / HTTP/x\r\n"},
		{"request field without colon", request, "GET / HTTP/1.1\r\nno colon\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pr, pw := io.Pipe()
			defer func() { _ = pw.Close() }()
			go func() { _, _ = io.WriteString(pw, tt.sent) }()
			done := make(chan error, 1)
			go func() { done <- tt.read(newHeadReader(pr)) }()
			select {
			case err := <-done:
				if err == nil || errors.Is(err, io.ErrUnexpectedEOF) {
					t.Errorf("error = %v, want a parse error", err)
				}
			case <-time.After(2 * time.Second):
				t.Error("the reader waits for the rest of the head")
			}
		})
	}
}

func TestRequestHeadBound(t *testing.T) {
	const (
		getPrefix = "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Pad: "
		suffix    = "\r\n\r\n"
	)
	exact := getPrefix + strings.Repeat("a", maxRequestHead-len(getPrefix)-len(suffix)) + suffix
	if len(exact) != maxRequestHead {
		t.Fatalf("test head is %d octets, want %d", len(exact), maxRequestHead)
	}
	req, err := newHeadReader(strings.NewReader(exact)).readRequest()
	if err != nil {
		t.Fatalf("head of %d octets: %v", len(exact), err)
	}
	_ = req.Body.Close()

	// A preceding empty CRLF is excluded from the budget.
	if _, err := newHeadReader(strings.NewReader("\r\n" + exact)).readRequest(); err != nil {
		t.Errorf("preceding empty CRLF: %v", err)
	}

	// A body after an otherwise valid head is excluded from the budget.
	postPrefix := "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\nX-Pad: "
	withBody := postPrefix + strings.Repeat("b", maxRequestHead-len(postPrefix)-len(suffix)) + suffix + "x"
	post, err := newHeadReader(strings.NewReader(withBody)).readRequest()
	if err != nil {
		t.Fatalf("head of %d octets with body: %v", len(withBody)-1, err)
	}
	body, err := io.ReadAll(post.Body)
	_ = post.Body.Close()
	if err != nil || string(body) != "x" {
		t.Errorf("body = %q, %v; want x", body, err)
	}

	overField := getPrefix + strings.Repeat("a", maxRequestHead-len(getPrefix)-len(suffix)+1) + suffix
	_, err = newHeadReader(strings.NewReader(overField)).readRequest()
	if !errors.Is(err, errRequestHeadTooLarge) || requestErrorStatus(err) != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("oversized field head error = %v, want 431", err)
	}

	longTarget := "GET http://example.com/" + strings.Repeat("a", maxRequestHead)
	_, err = newHeadReader(strings.NewReader(longTarget)).readRequest()
	if !errors.Is(err, errRequestTargetTooLong) || requestErrorStatus(err) != http.StatusRequestURITooLong {
		t.Errorf("unfinished long request line error = %v, want 414", err)
	}

	hugeField := "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX: " + strings.Repeat("a", maxRequestHead)
	_, err = newHeadReader(strings.NewReader(hugeField)).readRequest()
	if !errors.Is(err, errRequestHeadTooLarge) || requestErrorStatus(err) != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("unfinished long field line error = %v, want 431", err)
	}
}

func TestRequestHeadRejectsBareLFAndBareCR(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want error
	}{
		{"request line LF", "GET http://example.com/ HTTP/1.1\nHost: example.com\r\n\r\n", errBareRequestLF},
		{"field line LF", "GET http://example.com/ HTTP/1.1\r\nHost: example.com\n\r\n", errBareRequestLF},
		{"empty line LF", "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\n", errBareRequestLF},
		{"leading empty line LF", "\nGET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", errBareRequestLF},
		{"bare CR in request", "GET http://example.com/ HTTP/1.1\r\nHost: example.com\rX: y\r\n\r\n", errBareRequestCR},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newHeadReader(strings.NewReader(tt.raw)).readRequest()
			if !errors.Is(err, errMalformedRequest) || !errors.Is(err, tt.want) {
				t.Errorf("error = %v, want malformed with %v", err, tt.want)
			}
		})
	}

	// A preceding empty CRLF remains allowed.
	req, err := newHeadReader(strings.NewReader("\r\nGET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")).readRequest()
	if err != nil || req.Method != http.MethodGet {
		t.Errorf("preceding empty CRLF: request %v, error %v", req, err)
	}
}

func TestResponseHeadAcceptsBareLFAndRejectsBareCR(t *testing.T) {
	for _, raw := range []string{
		"HTTP/1.1 200 OK\nContent-Length: 0\n\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 0\n\n",
		"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n",
	} {
		resp, err := newHeadReader(strings.NewReader(raw)).readResponse(&http.Request{Method: http.MethodGet})
		if err != nil {
			t.Errorf("response %q: %v", raw, err)
			continue
		}
		_ = resp.Body.Close()
	}
	for _, raw := range []string{
		"HTTP/1.1 200 OK\r\nX: a\rb\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 200 O\rK\r\nContent-Length: 0\r\n\r\n",
	} {
		resp, err := newHeadReader(strings.NewReader(raw)).readResponse(&http.Request{Method: http.MethodGet})
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil || !errors.Is(err, errMalformedResponse) {
			t.Errorf("response %q error = %v, want malformed response", raw, err)
		}
	}
}

func TestRequestConflictingFraming(t *testing.T) {
	tests := []string{
		"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
		"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
		"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\ncontent-length: 5\r\ntransfer-encoding: chunked\r\n\r\n",
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
	}
	for _, raw := range tests {
		_, err := newHeadReader(strings.NewReader(raw)).readRequest()
		if !errors.Is(err, errMalformedRequest) || !errors.Is(err, errConflictingRequestFraming) {
			t.Errorf("request %q error = %v, want conflicting framing", raw, err)
		}
		if requestErrorStatus(err) != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", requestErrorStatus(err))
		}
	}

	for _, raw := range []string{
		"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
		"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
	} {
		if req, err := newHeadReader(strings.NewReader(raw)).readRequest(); err != nil {
			t.Errorf("unconflicted request %q: %v", raw, err)
		} else {
			_ = req.Body.Close()
		}
	}
}

func TestRequestTimeoutPartialAndSilent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prefix  string
		partial bool
	}{
		{"silence", "", false},
		{"leading empty only", "\r\n", false},
		{"partial request line", "GET http://example.com/ HTTP/1.1\r\nHost: ex", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer func() { _ = server.Close() }()
			defer func() { _ = client.Close() }()
			if tc.prefix != "" {
				go func() { _, _ = io.WriteString(client, tc.prefix) }()
			}
			_ = server.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			_, err := newHeadReader(server).readRequest()
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				t.Fatalf("error = %v, want timeout", err)
			}
			if got := errors.Is(err, errPartialRequestTimeout); got != tc.partial {
				t.Errorf("partial timeout = %v, want %v (error %v)", got, tc.partial, err)
			}
			if tc.partial && requestErrorStatus(err) != http.StatusRequestTimeout {
				t.Errorf("status = %d, want 408", requestErrorStatus(err))
			}
			if !tc.partial && requestErrorStatus(err) != 0 {
				t.Errorf("silent timeout status = %d, want 0", requestErrorStatus(err))
			}
		})
	}
}

func TestTraceHeadCaptureAndFilter(t *testing.T) {
	original := "TRACE http://example.com/a?Cookie=1 HTTP/1.1\r\nHost: example.com\r\nX-Keep: Authorization\r\nAuthorization: Basic x\r\nCookie: a=b\r\n continuation\r\nX-Api-Key: k\r\nX-Monkey: m\r\nVia: 1.1 other\r\n\r\n"
	r := newHeadReader(strings.NewReader(original))
	req, err := r.readRequest()
	if err != nil {
		t.Fatalf("read TRACE: %v", err)
	}
	_ = req.Body.Close()
	if got := string(r.traceRequestHead()); got != original {
		t.Errorf("captured head = %q, want %q", got, original)
	}
	want := "TRACE http://example.com/a?Cookie=1 HTTP/1.1\r\nHost: example.com\r\nX-Keep: Authorization\r\nVia: 1.1 other\r\n\r\n"
	got := filterTraceHead(r.traceRequestHead())
	if !bytes.Equal(got, []byte(want)) {
		t.Errorf("filtered head = %q, want %q", got, want)
	}

	// A preceding empty CRLF is not part of the captured TRACE head.
	r = newHeadReader(strings.NewReader("\r\n" + original))
	if _, err := r.readRequest(); err != nil {
		t.Fatalf("read TRACE with leading CRLF: %v", err)
	}
	if got := string(r.traceRequestHead()); got != original {
		t.Errorf("captured head with leading CRLF = %q, want %q", got, original)
	}
}

func TestFilterTraceHeadPureAndKeepsContinuations(t *testing.T) {
	head := []byte("TRACE / HTTP/1.1\r\nX-A: one\r\n two\r\nX-Token: t\r\n three\r\nX-B: value\r\n\r\n")
	original := slices.Clone(head)
	want := []byte("TRACE / HTTP/1.1\r\nX-A: one\r\n two\r\nX-B: value\r\n\r\n")
	got := filterTraceHead(head)
	if !bytes.Equal(got, want) {
		t.Errorf("filtered = %q, want %q", got, want)
	}
	if !bytes.Equal(head, original) {
		t.Errorf("input changed to %q, want %q", head, original)
	}
	if len(got) != len(want) {
		t.Errorf("filtered length = %d, want %d", len(got), len(want))
	}
}

// The second read brings the end of the first response and the whole next
// one. Replaying the head fills bufio exactly through the first body, so
// only the pushback reader knows that the connection is not silent.
func TestHeadReaderCountsUnsolicitedResponse(t *testing.T) {
	const status = "HTTP/1.1 200 A sufficiently long reason phrase here\r\n"
	const start = status + "X-Pad: "
	const end = "\r\nContent-Length: 3\r\n\r\none"
	const next = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo"
	first := start + strings.Repeat("x", 4096-len(start)-len(end)) + end
	r := newHeadReader(io.MultiReader(strings.NewReader(status), strings.NewReader(first[len(status):]+next)))
	for _, want := range []string{"one", "two"} {
		resp, err := r.readResponse(&http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(body) != want {
			t.Fatalf("body = %q, %v, want %q", body, err, want)
		}
		if want == "one" && r.Buffered() != len(next) {
			t.Errorf("reader reports %d bytes after first reply, want %d", r.Buffered(), len(next))
		}
	}
}

// A read past the prefix would block on a silent peer. Fail immediately
// instead, so every possible split is checked without a timing assumption.
func TestInvalidResponseFieldStopsAtLineEnd(t *testing.T) {
	for _, field := range []string{"Bad\x00Name: x", "X: bad\x7fvalue", "X: first\r\n bad\x00fold"} {
		wire := "HTTP/1.1 200 OK\r\n" + field + "\r\nY"
		for split := 0; split <= len(wire); split++ {
			silent := &silentPeer{}
			input := io.MultiReader(strings.NewReader(wire[:split]), strings.NewReader(wire[split:]), silent)
			resp, err := newHeadReader(input).readResponse(&http.Request{Method: http.MethodGet})
			if resp != nil {
				_ = resp.Body.Close()
			}
			if !errors.Is(err, errMalformedResponse) || silent.read {
				t.Fatalf("field %q split %d: error %v, waited for more bytes = %v", field, split, err, silent.read)
			}
		}
	}
}

type silentPeer struct{ read bool }

func (p *silentPeer) Read([]byte) (int, error) {
	p.read = true
	return 0, io.ErrNoProgress
}

func TestConnectFraming(t *testing.T) {
	for _, fields := range []string{"Content-Length: bad", "Content-Length: 3\nContent-Length: 4", "Transfer-Encoding: unknown\n folded"} {
		r := newHeadReader(strings.NewReader("HTTP/1.1 201 OK\n" + fields + "\n\ntunnel"))
		resp, err := readUpstreamResponse(r, &http.Request{Method: http.MethodConnect}, "proxy")
		if err != nil {
			t.Errorf("2xx with %q: %v", fields, err)
			continue
		}
		_ = resp.Body.Close()
		if resp.Header.Get(headerContentLength) != "" || len(resp.TransferEncoding) != 0 {
			t.Errorf("2xx kept framing for %q", fields)
		}
		if b, err := io.ReadAll(r); err != nil || string(b) != "tunnel" {
			t.Errorf("tunnel bytes = %q, %v", b, err)
		}
	}
	for _, head := range []string{"HTTP/1.0 200 OK\nTransfer-Encoding: chunked", "HTTP/1.1 407 Denied\nContent-Length: invalid\nTransfer-Encoding: chunked"} {
		r := newHeadReader(strings.NewReader(head + "\n\n"))
		resp, err := readUpstreamResponse(r, &http.Request{Method: http.MethodConnect}, "proxy")
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil || errors.Is(err, errUpstreamRejectedAuth) {
			t.Errorf("accepted %q", head)
		}
	}
	r := newHeadReader(strings.NewReader("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"))
	if _, err := r.readRequest(); !errors.Is(err, errMalformedRequest) {
		t.Errorf("duplicate zero length: %v", err)
	}
}

func TestTerminalTraceUserinfo(t *testing.T) {
	const host = "Example.test:8080"
	const path = "/a%2fb/@segment?q=@value"
	const fields = " HTTP/1.1\r\nhOsT: " + host + "\r\nMax-Forwards: 0\r\nX-Keep:\t@text  \r\n\r\n"
	for _, tc := range []struct {
		name, target, want string
	}{
		{"user and password", "http://user:sample@" + host + path, "http://" + host + path},
		{"embedded at sign", "HtTp://user:s@mpl@e@" + host + "?q=@value", "HtTp://" + host + "?q=@value"},
		{"escaped at sign", "http://user%40name@" + host + path, "http://" + host + path},
		{"user only", "http://user@" + host, "http://" + host},
		{"no userinfo", "http://" + host + path, "http://" + host + path},
		{"no at sign", "http://" + host + "/plain", "http://" + host + "/plain"},
		{"origin form", "/p?url=http://a@b", "/p?url=http://a@b"},
		{"single slash", "/u:sample@host/", "/u:sample@host/"},
		{"double slash", "//u:sample@host/", "//u:sample@host/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, requests := proxyRawRoundTrip(t, "TRACE "+tc.target+fields)
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK || len(requests) != 0 {
				t.Fatalf("status %d, forwarded %d requests", resp.StatusCode, len(requests))
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			want := "TRACE " + tc.want + fields
			if string(body) != want || resp.ContentLength != int64(len(want)) {
				t.Errorf("unexpected TRACE echo or length, want %q (%d bytes)", want, len(want))
			}
		})
	}
}
