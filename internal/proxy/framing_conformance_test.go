package proxy

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// RFC 9112 §6.1.

func TestE3_RFC9112_NonChunkedTransferEncoding_Request(t *testing.T) {
	tests := []struct {
		name string
		te   string
	}{
		{name: "no_chunked_at_all", te: "gzip"},
		{name: "chunked_not_final", te: "chunked, gzip"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := "POST http://example.com/e3 HTTP/1.1\r\n" +
				"Host: example.com\r\n" +
				"Transfer-Encoding: " + tc.te + "\r\n" +
				"\r\n"
			resp, reqs := proxyRawRoundTrip(t, raw)
			defer func() { _ = resp.Body.Close() }()

			if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusBadGateway {
				t.Errorf("status: want 400 or 502, got %d", resp.StatusCode)
			}
			if ps := resp.Header.Get(headerProxyStatus); !strings.Contains(ps, "http_") {
				t.Errorf("expected http_* Proxy-Status token, got %q", ps)
			}
			if len(reqs) != 0 {
				t.Errorf("upstream received %d requests; expected 0 (request must not be forwarded)", len(reqs))
			}
		})
	}
}

// RFC 9112 §6.1.

func TestE4_RFC9112_RequestContentLengthAnomalies(t *testing.T) {
	tests := []struct {
		name string
		cl   string
	}{
		{name: "negative", cl: "Content-Length: -1\r\n"},
		{name: "plus_prefix", cl: "Content-Length: +5\r\n"},
		{name: "hex_prefix", cl: "Content-Length: 0x05\r\n"},
		{name: "duplicate_differing", cl: "Content-Length: 5\r\nContent-Length: 7\r\n"},
		{name: "non_numeric", cl: "Content-Length: abc\r\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := "POST http://example.com/e4 HTTP/1.1\r\n" +
				"Host: example.com\r\n" +
				tc.cl +
				"\r\n"
			resp, reqs := proxyRawRoundTrip(t, raw)
			defer func() { _ = resp.Body.Close() }()

			if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusBadGateway {
				t.Errorf("status: want 400 or 502, got %d", resp.StatusCode)
			}
			if len(reqs) != 0 {
				t.Errorf("upstream received %d requests; expected 0", len(reqs))
			}
		})
	}
}

// RFC 9110 §5.5, RFC 9112 §11.1.

func TestE5_RFC9110_ResponseHeaderControlOctetsRejected(t *testing.T) {
	tests := []struct {
		name        string
		respHeaders string
	}{
		{
			name:        "bare_CR_in_value",
			respHeaders: "X-Evil: foo\rInjected: 1\r\n",
		},
		{
			name:        "NUL_in_value",
			respHeaders: "X-Evil: foo\x00bar\r\n",
		},
		{
			name:        "bel_control_in_value",
			respHeaders: "X-Evil: foo\x07bar\r\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			canned := "HTTP/1.1 200 OK\r\n" +
				tc.respHeaders +
				"Content-Length: 0\r\n" +
				"\r\n"
			resp := rawCannedUpstreamRoundTrip(t, "/e5", canned)
			defer func() { _ = resp.Body.Close() }()

			assertStatusCode(t, resp, http.StatusBadGateway)
			if ps := resp.Header.Get(headerProxyStatus); !strings.Contains(ps, "http_protocol_error") {
				t.Errorf("expected Proxy-Status to contain 'http_protocol_error', got %q", ps)
			}
			if got := resp.Header.Get("Injected"); got != "" {
				t.Errorf("client saw injected header %q; expected absent", got)
			}
		})
	}
}

// RFC 9110 §5.5.

func TestE5_RFC9110_RequestHeaderCRLFNotForwarded(t *testing.T) {
	raw := "GET http://example.com/e5b HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"X-Evil: foo\r\n X-Continued: tab-folded\r\n" +
		"\r\n"
	resp, reqs := proxyRawRoundTrip(t, raw)
	defer func() { _ = resp.Body.Close() }()

	for _, r := range reqs {
		for k, vs := range r.Header {
			for _, v := range vs {
				if strings.ContainsAny(v, "\r\n") {
					t.Errorf("upstream header %q has CR/LF in value %q", k, v)
				}
			}
		}
	}
}

// RFC 9112 §7.1.1.

func TestE6_RFC9112_ChunkExtensionsForwardedSafely(t *testing.T) {
	const wantBody = "hello"

	raw := "POST http://example.com/e6 HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"\r\n" +
		"5;ext=foo\r\nhello\r\n" +
		"0\r\n" +
		"\r\n"
	resp, reqs := proxyRawRoundTrip(t, raw)
	defer func() { _ = resp.Body.Close() }()
	assertStatusCode(t, resp, http.StatusOK)

	if len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}
	if got := string(reqs[0].BodyBytes); got != wantBody {
		t.Errorf("upstream body: want %q, got %q", wantBody, got)
	}
}

func TestValidateResponseHeaderBytes_Unit(t *testing.T) {
	tests := []struct {
		name    string
		hdr     http.Header
		wantErr bool
	}{
		{name: "clean", hdr: http.Header{"X-Ok": {"value"}}},
		{name: "tab_ok", hdr: http.Header{"X-Ok": {"a\tb"}}},
		{name: "obs_text_high_ok", hdr: http.Header{"X-Ok": {"a\xc3\xa9"}}},
		{name: "empty_value_ok", hdr: http.Header{"X-Ok": {""}}},
		{name: "bare_CR", hdr: http.Header{"X-Bad": {"a\rb"}}, wantErr: true},
		{name: "bare_LF", hdr: http.Header{"X-Bad": {"a\nb"}}, wantErr: true},
		{name: "NUL", hdr: http.Header{"X-Bad": {"a\x00b"}}, wantErr: true},
		{name: "BEL", hdr: http.Header{"X-Bad": {"a\x07b"}}, wantErr: true},
		{name: "DEL", hdr: http.Header{"X-Bad": {"a\x7fb"}}, wantErr: true},
		{name: "bad_name_space", hdr: http.Header{"X Bad": {"v"}}, wantErr: true},
		{name: "bad_name_paren", hdr: http.Header{"X(Bad)": {"v"}}, wantErr: true},
		{name: "bad_name_colon_in_key", hdr: http.Header{"X:Bad": {"v"}}, wantErr: true},
		{name: "bad_name_empty", hdr: http.Header{"": {"v"}}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{Header: tc.hdr}
			pe := validateResponseHeaderBytes(resp)
			if tc.wantErr && pe == nil {
				t.Error("expected error, got nil")
			}
			if !tc.wantErr && pe != nil {
				t.Errorf("expected nil, got error: %s", pe.errorType)
			}
		})
	}
}

// RFC 9112 §7.1.2.

func TestE7_RFC9112_ChunkedResponseWithTrailerConsistent(t *testing.T) {
	canned := "HTTP/1.1 200 OK\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Trailer: X-Checksum\r\n" +
		"\r\n" +
		"5\r\nhello\r\n" +
		"0\r\n" +
		"X-Checksum: abc123\r\n" +
		"\r\n"
	resp := rawCannedUpstreamRoundTrip(t, "/e7", canned)
	defer func() { _ = resp.Body.Close() }()
	assertStatusCode(t, resp, http.StatusOK)

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !bytes.Equal(body, []byte("hello")) {
		t.Errorf("body: want %q, got %q", "hello", body)
	}

	advertised := resp.Header.Get(headerTrailer)
	if advertised != "" {
		if v := resp.Trailer.Get(advertised); v == "" {
			t.Errorf("Trailer %q advertised but absent from resp.Trailer (=%v)", advertised, resp.Trailer)
		}
	}
}

// RFC 9112 §6.1.
func TestE1_RFC9112_TEAndCLRequestClosesConnection(t *testing.T) {
	for _, path := range interimPaths {
		t.Run(path.name, func(t *testing.T) {
			addr, reqs := keepAliveUpstream(t, 2, func(int, *http.Request) string {
				return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
			})
			conn, err := net.Dial("tcp", startInterimProxy(t, addr, path.direct))
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			raw := "POST http://" + addr + "/first HTTP/1.1\r\nHost: " + addr + "\r\n" +
				"Transfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n0\r\n\r\n" +
				"GET http://" + addr + "/smuggled HTTP/1.1\r\nHost: " + addr + "\r\n\r\n"
			if _, err := io.WriteString(conn, raw); err != nil {
				t.Fatalf("write requests: %v", err)
			}
			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("connection stayed open: %v", err)
			}
			assertExactProxyError(t, got, http.StatusBadRequest, badRequestProxyStatus, "181", badRequestBody)
			assertNoMoreRequests(t, reqs, "the server")
		})
	}
}
