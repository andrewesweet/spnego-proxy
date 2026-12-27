package proxy

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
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

// TestResponseReaderRejectsMalformedHeadAtOnce verifies that a peer that sends a
// line that cannot be part of a head, and then stays silent, does not hold the
// reader.
func TestResponseReaderRejectsMalformedHeadAtOnce(t *testing.T) {
	response := func(r *responseReader) error {
		resp, err := r.readResponse(&http.Request{Method: http.MethodGet})
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	tests := []struct {
		name string
		read func(*responseReader) error
		sent string
	}{
		{"response not HTTP", response, "THIS IS NOT HTTP\r\n"},
		{"response status", response, "HTTP/1.1 error\r\n"},
		{"response field without colon", response, "HTTP/1.1 200 OK\r\nno colon\r\n"},
		{"invalid name", response, "HTTP/1.1 200 OK\r\nBad\x00Name: x\r\n"},
		{"invalid value", response, "HTTP/1.1 200 OK\r\nX: bad\x00value\r\n"},
		{"response fold first", response, "HTTP/1.1 200 OK\r\n fold: x\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pr, pw := io.Pipe()
			defer func() { _ = pw.Close() }()
			go func() { _, _ = io.WriteString(pw, tt.sent) }()
			done := make(chan error, 1)
			go func() { done <- tt.read(newResponseReader(pr)) }()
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

// The second read brings the end of the first response and the whole next
// one. Replaying the head fills bufio exactly through the first body, so
// only the pushback reader knows that the connection is not silent.
func TestResponseReaderCountsUnsolicitedResponse(t *testing.T) {
	const status = "HTTP/1.1 200 A sufficiently long reason phrase here\r\n"
	const start = status + "X-Pad: "
	const end = "\r\nContent-Length: 3\r\n\r\none"
	const next = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo"
	first := start + strings.Repeat("x", 4096-len(start)-len(end)) + end
	r := newResponseReader(io.MultiReader(strings.NewReader(status), strings.NewReader(first[len(status):]+next)))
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
			resp, err := newResponseReader(input).readResponse(&http.Request{Method: http.MethodGet})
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
