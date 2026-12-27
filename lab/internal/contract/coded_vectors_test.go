package contract

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func plainGuardianRow() guardianCase {
	return guardianCase{
		File:    "test.yaml",
		Name:    "plain GET",
		URI:     "/plain",
		Method:  "GET",
		Version: "HTTP/1.1",
	}
}

func ambiguousGuardianRow() guardianCase {
	return guardianCase{
		File:    "test.yaml",
		Name:    "TE and CL together",
		URI:     "/ambiguous",
		Method:  "POST",
		Version: "HTTP/1.1",
		Headers: []guardianHeader{
			{Name: "Transfer-Encoding", Value: "chunked"},
			{Name: "Content-Length", Value: "5"},
		},
	}
}

func startTestProxy(t *testing.T, handler func(net.Conn)) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				handler(c)
			}()
		}
	}()
	stop := func() {
		_ = ln.Close()
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}
	return ln.Addr().String(), stop
}

func forwardBytes(addr string, raw []byte) {
	up, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	_ = up.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = up.Write(raw)
}

func requestHasHost(raw []byte) bool {
	head, _, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	lines := strings.Split(string(head), "\r\n")
	for _, line := range lines[1:] {
		name, _, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(name, "Host") {
			return true
		}
	}
	return false
}

func TestBuildGuardianRawAddsHost(t *testing.T) {
	base := guardianCase{URI: "/x", Method: "GET", Version: "HTTP/1.1"}
	cases := []struct {
		name       string
		headers    []guardianHeader
		want       string
		wantAbsent string
	}{
		{
			name: "none",
			want: "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
		},
		{
			name:    "before other fields",
			headers: []guardianHeader{{Name: "X-Test", Value: "1"}},
			want:    "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\nX-Test:1\r\n\r\n",
		},
		{
			name:       "lowercase host kept",
			headers:    []guardianHeader{{Name: "host", Value: "other"}},
			want:       "GET http://example.com/x HTTP/1.1\r\nhost:other\r\n\r\n",
			wantAbsent: "Host: example.com",
		},
		{
			name:       "exact host kept",
			headers:    []guardianHeader{{Name: "Host", Value: "other"}},
			want:       "GET http://example.com/x HTTP/1.1\r\nHost:other\r\n\r\n",
			wantAbsent: "Host: example.com",
		},
		{
			name:       "odd host spelling is the field under test",
			headers:    []guardianHeader{{Name: "Host ", Value: "other"}},
			want:       "GET http://example.com/x HTTP/1.1\r\nHost :other\r\n\r\n",
			wantAbsent: "Host: example.com",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			c.Headers = tc.headers
			got := string(buildGuardianRaw(c))
			if got != tc.want {
				t.Fatalf("raw = %q, want %q", got, tc.want)
			}
			if tc.wantAbsent != "" && strings.Contains(got, tc.wantAbsent) {
				t.Fatalf("raw = %q, unexpectedly contains %q", got, tc.wantAbsent)
			}
		})
	}
}

func TestGuardianPlainlyValid(t *testing.T) {
	row := func(mut func(*guardianCase)) guardianCase {
		c := plainGuardianRow()
		if mut != nil {
			mut(&c)
		}
		return c
	}
	cases := []struct {
		name string
		c    guardianCase
		want bool
	}{
		{"plain GET", plainGuardianRow(), true},
		{"http 1.0", row(func(c *guardianCase) { c.Version = "HTTP/1.0" }), false},
		{"bad method", row(func(c *guardianCase) { c.Method = "bad\x01" }), false},
		{"tab in target", row(func(c *guardianCase) { c.URI = "/a\tb" }), false},
		{"fragment in target", row(func(c *guardianCase) { c.URI = "/a#frag" }), false},
		{"raw non-ascii target", row(func(c *guardianCase) { c.URI = "/странные" }), false},
		{"unsafe target byte", row(func(c *guardianCase) { c.URI = "/a<b" }), false},
		{"percent escape in target", row(func(c *guardianCase) { c.URI = "/a%20b" }), true},
		{"bad percent escape", row(func(c *guardianCase) { c.URI = "/a%2" }), false},
		{"valid chunked", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{{Name: "Transfer-Encoding", Value: " ChUnKeD"}}
		}), true},
		{"chunked with param", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{{Name: "Transfer-Encoding", Value: "chunked;x"}}
		}), false},
		{"chunked list", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{{Name: "Transfer-Encoding", Value: "gzip, chunked"}}
		}), false},
		{"two TE lines", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{
				{Name: "Transfer-Encoding", Value: "chunked"},
				{Name: "Transfer-Encoding", Value: "chunked"},
			}
		}), false},
		{"valid CL", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{{Name: "Content-Length", Value: " 5 "}}
		}), true},
		{"zero CL", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{{Name: "Content-Length", Value: "0"}}
		}), true},
		{"CL list", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{{Name: "Content-Length", Value: "5,5"}}
		}), false},
		{"two CL lines", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{
				{Name: "Content-Length", Value: "5"},
				{Name: "Content-Length", Value: "5"},
			}
		}), false},
		{"CL sign", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{{Name: "Content-Length", Value: "+5"}}
		}), false},
		{"CL overflow", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{{Name: "Content-Length", Value: "18446744073709551616"}}
		}), false},
		{"TE and CL", ambiguousGuardianRow(), false},
		{"bad field name", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{{Name: "Bad Name", Value: "x"}}
		}), false},
		{"bad field value", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{{Name: "X-Test", Value: "bad\x00value"}}
		}), false},
		{"odd host spelling", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{{Name: "Host ", Value: "example.com"}}
		}), false},
		{"two hosts", row(func(c *guardianCase) {
			c.Headers = []guardianHeader{
				{Name: "Host", Value: "a"},
				{Name: "Host", Value: "b"},
			}
		}), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := guardianPlainlyValid(tc.c); got != tc.want {
				t.Fatalf("guardianPlainlyValid = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRowCatchesForwardOnRefusal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
	}{
		{"before answer", -1},
		{"100ms after answer", 100 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up, err := startVectorUpstream()
			if err != nil {
				t.Fatal(err)
			}
			defer up.Close()
			proxyAddr, stopProxy := startTestProxy(t, func(c net.Conn) {
				req, err := io.ReadAll(c)
				if err != nil {
					return
				}
				const refusal = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
				if tc.delay < 0 {
					forwardBytes(up.addr, req)
					_, _ = io.WriteString(c, refusal)
					return
				}
				_, _ = io.WriteString(c, refusal)
				time.Sleep(tc.delay)
				forwardBytes(up.addr, req)
			})
			defer stopProxy()
			err = runGuardianRow(proxyAddr, up, ambiguousGuardianRow())
			if err == nil {
				t.Fatal("row passed although the refusal forwarded the request")
			}
			if !strings.Contains(err.Error(), "forwarded bytes upstream") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestMissingHostProxyIsNotFooled(t *testing.T) {
	up, err := startVectorUpstream()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	const refusal = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
	proxyAddr, stopProxy := startTestProxy(t, func(c net.Conn) {
		req, err := io.ReadAll(c)
		if err != nil {
			return
		}
		if !requestHasHost(req) {
			_, _ = io.WriteString(c, refusal)
			return
		}
		forwardBytes(up.addr, req)
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	})
	defer stopProxy()
	if err := runGuardianRow(proxyAddr, up, plainGuardianRow()); err != nil {
		t.Fatalf("plain row was refused as missing Host: %v", err)
	}
	if err := runGuardianRow(proxyAddr, up, ambiguousGuardianRow()); err == nil {
		t.Fatal("blind forwarding of an ambiguous row passed")
	}
}

func TestRowAllowsSlowBody(t *testing.T) {
	up, err := startVectorUpstream()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	row := guardianCase{
		File:    "test.yaml",
		Name:    "slow body",
		URI:     "/slow",
		Method:  "POST",
		Version: "HTTP/1.1",
		Headers: []guardianHeader{{Name: "Content-Length", Value: "5"}},
	}
	proxyAddr, stopProxy := startTestProxy(t, func(c net.Conn) {
		req, err := io.ReadAll(c)
		if err != nil {
			return
		}
		idx := bytes.Index(req, []byte("\r\n\r\n"))
		if idx < 0 {
			return
		}
		upConn, err := net.DialTimeout("tcp", up.addr, 2*time.Second)
		if err != nil {
			return
		}
		defer upConn.Close()
		_ = upConn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := upConn.Write(req[:idx+4]); err != nil {
			return
		}
		time.Sleep(400 * time.Millisecond)
		if _, err := upConn.Write(req[idx+4:]); err != nil {
			return
		}
		m, err := ReadResponse(bufio.NewReader(upConn), false)
		if err != nil || m.StatusCode != 200 {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	})
	defer stopProxy()
	if err := runGuardianRow(proxyAddr, up, row); err != nil {
		t.Fatalf("row failed while body arrived after 400ms: %v", err)
	}
}

func TestRowRejectsRefusalOfPlainlyValid(t *testing.T) {
	up, err := startVectorUpstream()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	proxyAddr, stopProxy := startTestProxy(t, func(c net.Conn) {
		_, _ = io.ReadAll(c)
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
	})
	defer stopProxy()
	err = runGuardianRow(proxyAddr, up, plainGuardianRow())
	if err == nil {
		t.Fatal("4xx to a plainly valid row passed")
	}
	if !strings.Contains(err.Error(), "plainly valid") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRowAllowsIdleUpstreamOnRefusal(t *testing.T) {
	up, err := startVectorUpstream()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	proxyAddr, stopProxy := startTestProxy(t, func(c net.Conn) {
		_, _ = io.ReadAll(c)
		upConn, err := net.DialTimeout("tcp", up.addr, 2*time.Second)
		if err != nil {
			return
		}
		defer func() {
			time.Sleep(300 * time.Millisecond)
			_ = upConn.Close()
		}()
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
	})
	defer stopProxy()
	if err := runGuardianRow(proxyAddr, up, ambiguousGuardianRow()); err != nil {
		t.Fatalf("idle upstream connection after refusal failed the row: %v", err)
	}
}

func TestVectorUpstreamServesReusedConnectionAcrossRows(t *testing.T) {
	up, err := startVectorUpstream()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	var mu sync.Mutex
	var upConn net.Conn
	var upBR *bufio.Reader
	proxyAddr, stopProxy := startTestProxy(t, func(c net.Conn) {
		req, err := io.ReadAll(c)
		if err != nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if upConn == nil {
			conn, err := net.DialTimeout("tcp", up.addr, 2*time.Second)
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			upConn = conn
			upBR = bufio.NewReader(conn)
		}
		if _, err := upConn.Write(req); err != nil {
			return
		}
		m, err := ReadResponse(upBR, false)
		if err != nil || m.StatusCode != 200 {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	})
	defer func() {
		stopProxy()
		mu.Lock()
		if upConn != nil {
			_ = upConn.Close()
		}
		mu.Unlock()
	}()
	firstRow := plainGuardianRow()
	firstRow.URI = "/one"
	secondRow := plainGuardianRow()
	secondRow.URI = "/two"
	if err := runGuardianRow(proxyAddr, up, firstRow); err != nil {
		t.Fatalf("first reused row failed: %v", err)
	}
	if err := runGuardianRow(proxyAddr, up, secondRow); err != nil {
		t.Fatalf("second reused row failed: %v", err)
	}
}

func TestCredentialStatusParameters(t *testing.T) {
	const want = "proxy_configuration_error"
	for _, tc := range []struct {
		fields string
		valid  bool
	}{
		{"details=public; error=" + want, true},
		{"error=" + want + `; details="public"`, true},
		{"details=public", false},
		{`error="proxy_configuration_error"`, false},
		{"details=public; error=proxy_internal_error", false},
		{"received-status=407; error=" + want, false},
	} {
		err := validateProxyStatusValue("spnego-proxy; "+tc.fields, want)
		if (err == nil) != tc.valid {
			t.Errorf("%s: got %v", tc.fields, err)
		}
	}
}

func TestGuardianRequires400ForBothFieldsAndBareLF(t *testing.T) {
	up, err := startVectorUpstream()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	addr, stop := startTestProxy(t, func(c net.Conn) {
		_, _ = io.ReadAll(c)
		_, _ = io.WriteString(c, "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n")
	})
	defer stop()
	lf := plainGuardianRow()
	lf.Headers = []guardianHeader{{Name: "X-Test", Value: "abc\nX-Other: def"}}
	for _, row := range []guardianCase{ambiguousGuardianRow(), lf} {
		if err := runGuardianRow(addr, up, row); err == nil || !strings.Contains(err.Error(), "want 400") {
			t.Errorf("%s: 409 must fail the 400 rule, got %v", row.Name, err)
		}
	}
}
