package proxy

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// TestResponseReaderKeepsStreamAligned reads several responses and trailing
// tunnel bytes from one stream, whatever sizes the bytes arrive in, with a
// head larger than the read buffer in the middle.
func TestResponseReaderKeepsStreamAligned(t *testing.T) {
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
			r := newResponseReader(wrap(strings.NewReader(stream)))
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

// TestResponseReaderRejectsNonHTTPAtOnce verifies that a server that sends
// something else and then stays silent does not hold the reader.
func TestResponseReaderRejectsNonHTTPAtOnce(t *testing.T) {
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	go func() { _, _ = io.WriteString(pw, "THIS IS NOT HTTP\r\n") }()

	resp, err := newResponseReader(pr).readResponse(&http.Request{Method: http.MethodGet})
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("non-HTTP response accepted")
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("error = %v, want a parse error", err)
	}
}
