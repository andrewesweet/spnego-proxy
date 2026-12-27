package contract

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	http234BareMarker = "http234-bare-cr-marker"
	http234AfterFault = "http234-after-fault"
)

func http234Loopback() string { return net.IPv4(127, 0, 0, 1).String() }

func http234ClosedLoopback() string {
	return net.JoinHostPort(http234Loopback(), "1")
}

// http234SplitHead returns a response head with CRLF on every line and no bare
// CR or LF inside a line. The body is everything after the empty line.
func http234SplitHead(raw []byte) (head, body []byte, err error) {
	i := bytes.Index(raw, []byte("\r\n\r\n"))
	if i < 0 {
		return nil, nil, fmt.Errorf("no complete CRLF response head in %s", rawSnippet(raw, 160))
	}
	head, body = raw[:i+4], raw[i+4:]
	rest := head
	for lineNo := 1; len(rest) > 0; lineNo++ {
		j := bytes.Index(rest, []byte("\r\n"))
		if j < 0 {
			return nil, nil, fmt.Errorf("response head line %d lacks CRLF", lineNo)
		}
		line := rest[:j]
		if bytes.IndexByte(line, '\r') >= 0 || bytes.IndexByte(line, '\n') >= 0 {
			return nil, nil, fmt.Errorf("response head line %d contains a bare line end", lineNo)
		}
		rest = rest[j+2:]
	}
	return head, body, nil
}

func http234ParseResponse(raw []byte) (int, []HeaderField, []byte, error) {
	head, body, err := http234SplitHead(raw)
	if err != nil {
		return 0, nil, nil, err
	}
	code, fields, err := parseRawResponseHead(head)
	if err != nil {
		return 0, nil, nil, err
	}
	return code, fields, body, nil
}

// http234CheckProxyErrorAnswer checks one complete proxy error response. The
// client request uses Connection: close, so the answer must both announce and
// complete closure. forbidden holds synthetic markers that must not leak.
func http234CheckProxyErrorAnswer(raw []byte, endErr error, timedOut bool, wantStatus int, wantToken string, forbidden ...string) error {
	if timedOut {
		return errors.New("client connection stayed open after the answer")
	}
	if len(raw) == 0 {
		return fmt.Errorf("no answer before the connection ended (%v)", endErr)
	}
	if !errors.Is(endErr, io.EOF) && !isRuleReset(endErr) {
		return fmt.Errorf("client connection ended with %v after the answer", endErr)
	}
	code, fields, body, err := http234ParseResponse(raw)
	if err != nil {
		return err
	}
	if code != wantStatus {
		return fmt.Errorf("status: want %d, got %d", wantStatus, code)
	}
	if err := checkOwnError(fields, wantToken); err != nil {
		return err
	}
	if !placeHasClose(fields) {
		return fmt.Errorf("Connection: want close, got %q", rawHeaderValues(fields, "Connection"))
	}
	n, ok, err := contentLength(fields)
	if err != nil || !ok {
		return fmt.Errorf("Content-Length missing or invalid: %v", err)
	}
	if int64(len(body)) != n {
		return fmt.Errorf("body has %d octets, Content-Length says %d", len(body), n)
	}
	for _, marker := range forbidden {
		if bytes.Contains(raw, []byte(marker)) {
			return fmt.Errorf("answer leaks forbidden bytes %q", marker)
		}
	}
	return nil
}

func http234CheckBareCRAnswer(raw []byte, endErr error, timedOut bool) error {
	return http234CheckProxyErrorAnswer(raw, endErr, timedOut, 502, "http_protocol_error", http234BareMarker)
}

// http234CheckChunkLF judges a response to a malformed chunked upstream body.
// Before any final response byte a 502 is acceptable. Once a final response has
// started it must be cut: a chunked client response may end with FIN or RST but
// must have no last chunk; a close-delimited response (including an HTTP/1.0
// client) must end with RST.
func http234CheckChunkLF(raw []byte, endErr error, timedOut bool, clientHTTP11 bool) error {
	if timedOut {
		return errors.New("connection stayed open after malformed chunk framing")
	}
	if len(raw) == 0 {
		return fmt.Errorf("no response before connection ended (%v)", endErr)
	}
	code, fields, body, err := http234ParseResponse(raw)
	if err != nil {
		return err
	}
	if bytes.Contains(raw, []byte(http234AfterFault)) {
		return errors.New("post-fault bytes reached the client")
	}
	if code == 502 {
		if err := http234CheckProxyErrorAnswer(raw, endErr, false, 502, "http_protocol_error", http234AfterFault); err != nil {
			return fmt.Errorf("502 before final bytes: %w", err)
		}
		return nil
	}
	if code != 200 {
		return fmt.Errorf("want 502 before start or a started 200, got %d", code)
	}
	if !errors.Is(endErr, io.EOF) && !isRuleReset(endErr) {
		return fmt.Errorf("cut response ended with %v, want close or reset", endErr)
	}
	if bytes.Contains(body, []byte("HTTP/1.")) {
		return errors.New("second response bytes appeared after the started response")
	}
	chunked := hasChunkedHeader(fields)
	if !clientHTTP11 && chunked {
		return fmt.Errorf("HTTP/1.0 client received Transfer-Encoding %q", rawHeaderValues(fields, "Transfer-Encoding"))
	}
	n, declared, err := contentLength(fields)
	if err != nil {
		return err
	}
	if declared && (chunked || n <= int64(len(body))) {
		return fmt.Errorf("Content-Length %d with %d bytes and chunked=%t does not show a cut", n, len(body), chunked)
	}
	if chunked {
		return checkCutChunks(body)
	}
	if !bytes.HasPrefix([]byte("HELLO"), body) {
		return errors.New("unexpected bytes in cut body")
	}
	if !isRuleReset(endErr) && (!clientHTTP11 || !declared) {
		return fmt.Errorf("response ended with FIN (%v), want a reset", endErr)
	}
	return nil
}

// The only data before any of the five faults is at most HELLO.
// Accept a prefix, split into any number of chunks. A cut can be in
// the middle of a line, a data block or its terminator.
func checkCutChunks(body []byte) error {
	allowed := []byte("HELLO")
	for len(body) > 0 {
		line, rest, complete := bytes.Cut(body, []byte("\r\n"))
		if !complete {
			line = bytes.TrimSuffix(line, []byte("\r"))
		}
		if bytes.ContainsAny(line, "\r\n") {
			return errors.New("bare line end in chunk size")
		}
		if !complete {
			return nil
		}
		size, _, _ := strings.Cut(string(line), ";")
		n, err := strconv.ParseUint(strings.TrimSpace(size), 16, 64)
		if err != nil || n == 0 {
			return fmt.Errorf("invalid or final chunk size %q", size)
		}
		got := min(n, uint64(len(rest)))
		if !bytes.HasPrefix(allowed, rest[:got]) {
			return errors.New("unexpected bytes in cut chunk data")
		}
		allowed = allowed[got:]
		rest = rest[got:]
		if len(rest) == 0 || bytes.Equal(rest, []byte("\r")) {
			return nil
		}
		var ok bool
		body, ok = bytes.CutPrefix(rest, []byte("\r\n"))
		if !ok {
			return errors.New("bare or malformed terminator after chunk data")
		}
	}
	return nil
}

// HTTP-4: bare CR in response heads.

var http234BareCRParts = []string{"status", "field", "field-name", "empty"}

func http234BareCRResponse(base, part string) string {
	lines := strings.SplitAfter(base, "\r\n")
	switch part {
	case "status":
		line := strings.TrimSuffix(lines[0], "\r\n")
		lines[0] = line + "\rX-Bare: " + http234BareMarker + "\r\n"
	case "field":
		line := strings.TrimSuffix(lines[1], "\r\n")
		lines[1] = line + "\rX-Bare: " + http234BareMarker + "\r\n"
	case "field-name":
		lines[1] = strings.Replace(lines[1], "X-End:", "X-Bare\rName:", 1)
	case "empty":
		lines[len(lines)-2] = "\r\r\n\r\n"
	}
	return strings.Join(lines, "")
}

func runHTTP234BareCR(ctx context.Context, cc *CaseContext, route string) error {
	replies := make(chan string, 1)
	srv, err := startRuleServer(func(s *ruleServer, _ int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		if _, err := ReadRequest(bufio.NewReader(c), true); err != nil {
			return
		}
		select {
		case reply := <-replies:
			_, _ = io.WriteString(c, reply)
		case <-s.Done():
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	req := "GET http://example.com/http234-bare-cr HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
	var flags []string
	up := srv.Addr()
	final := "HTTP/1.1 200 OK\r\nX-End: final\r\nContent-Length: 0\r\n\r\n"
	switch route {
	case "direct":
		flags = []string{"-noproxy", http234Loopback()}
		up = http234ClosedLoopback()
		req = "GET http://" + srv.Addr() + "/http234-bare-cr HTTP/1.1\r\nHost: " + srv.Addr() + "\r\nConnection: close\r\n\r\n"
	case "connect":
		req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n"
		final = "HTTP/1.1 200 OK\r\nX-End: final\r\n\r\n"
	}
	k, p, err := ruleKDCAndProxy(ctx, cc, up, flags...)
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()

	for _, interim := range []bool{false, true} {
		head := final
		if interim {
			head = "HTTP/1.1 103 Early Hints\r\nX-End: hints\r\n\r\n"
		}
		for _, part := range http234BareCRParts {
			reply := http234BareCRResponse(head, part)
			if interim {
				reply += final
			}
			select {
			case replies <- reply:
			default:
				return errors.New("previous request did not reach the far side")
			}
			c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
			if err != nil {
				return err
			}
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c, req); err != nil {
				_ = c.Close()
				return err
			}
			raw, endErr, timedOut := readAllClient(c, 6*time.Second)
			_ = c.Close()
			if err := http234CheckBareCRAnswer(raw, endErr, timedOut); err != nil {
				return fmt.Errorf("bare CR in %s (interim=%t, route=%s): %w; raw %s", part, interim, route, err, rawSnippet(raw, 256))
			}
		}
	}
	srv.Close()
	return errors.Join(http234ServerErrors(srv)...)
}

func http234ServerErrors(s *ruleServer) []error {
	var out []error
	for _, e := range s.Errors() {
		out = append(out, errors.New(e))
	}
	return out
}

// HTTP-4: LF at chunk boundaries.

type http234ChunkLFCase struct {
	name string
	body string
}

var http234ChunkLFVariants = []http234ChunkLFCase{
	{"chunk-size", "13\n" + http234AfterFault + "\r\n0\r\n\r\n"},
	{"chunk-size-extension", "13;ext=1\n" + http234AfterFault + "\r\n0\r\n\r\n"},
	{"last-chunk", "5\r\nHELLO\r\n0\n\r\n"},
	{"last-chunk-extension", "5\r\nHELLO\r\n0;ext=1\n\r\n"},
	{"chunk-data-end", "5\r\nHELLO\n13\r\n" + http234AfterFault + "\r\n0\r\n\r\n"},
}

// Only the first request on a new server connection can get the
// second answer. The old handler records any attempt to reuse it.
func afterChunkError(c io.Writer, br *bufio.Reader, probe string) error {
	m, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("incomplete local 502: %w", err)
	}
	if m.StatusCode != 502 || bytes.Contains(m.Body, []byte(http234AfterFault)) {
		return errors.New("expected a clean local 502")
	}
	if err := checkOwnError(m.Fields, "http_protocol_error"); err != nil {
		return err
	}
	if err := errorConnection(m, false); err != nil {
		return err
	}
	if _, err := io.WriteString(c, probe); err != nil {
		return fmt.Errorf("GET after 502: %w", err)
	}
	m, err = ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("response after 502: %w", err)
	}
	if m.StatusCode != 200 || string(m.Body) != "fresh" {
		return errors.New("missing answer from fresh server connection after 502")
	}
	return errorConnection(m, true)
}

func readChunkTrial(c net.Conn, http11 bool, probe string) error {
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	br := bufio.NewReader(c)
	if http11 {
		prefix, err := br.Peek(len("HTTP/1.1 502"))
		if err != nil {
			return fmt.Errorf("no final status before close (%v), got %q", err, prefix)
		}
		if bytes.HasSuffix(prefix, []byte(" 502")) {
			return afterChunkError(c, br, probe)
		}
	}
	raw, end, timeout := readAllFrom(c, br, 6*time.Second)
	return http234CheckChunkLF(raw, end, timeout, http11)
}

func runHTTP234ChunkLF(ctx context.Context, cc *CaseContext, route string) error {
	replies := make(chan string, 1)
	srv, err := startRuleServer(func(s *ruleServer, _ int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		br := bufio.NewReader(c)
		req, err := ReadRequest(br, false)
		if err != nil {
			s.AddErr("read request: %v", err)
			return
		}
		if strings.HasSuffix(req.Target, "/after-502") {
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfresh")
			return
		}
		select {
		case reply := <-replies:
			if _, err := io.WriteString(c, reply); err != nil {
				s.AddErr("write malformed response: %v", err)
				return
			}
			// No bytes may be sent back on the upstream connection after the
			// malformed chunk framing, including a reused second request.
			var b [1]byte
			if n, _ := br.Read(b[:]); n > 0 {
				s.AddErr("proxy sent bytes on the upstream connection after malformed chunk framing: %s", rawSnippet(b[:n], 64))
			}
		case <-s.Done():
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	var flags []string
	up := srv.Addr()
	host := "example.com"
	target := "http://example.com/http234-chunk-lf"
	switch route {
	case "direct":
		flags = []string{"-noproxy", http234Loopback()}
		up = http234ClosedLoopback()
		host = srv.Addr()
		target = "http://" + srv.Addr() + "/http234-chunk-lf"
	}
	k, p, err := ruleKDCAndProxy(ctx, cc, up, flags...)
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()

	const head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-End: final\r\n\r\n"
	var failures []error
	for _, clientHTTP11 := range []bool{true, false} {
		proto := "HTTP/1.0"
		if clientHTTP11 {
			proto = "HTTP/1.1"
		}
		req := "GET " + target + " " + proto + "\r\nHost: " + host + "\r\n\r\n"
		probe := "GET " + target + "/after-502 HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
		for _, variant := range http234ChunkLFVariants {
			select {
			case replies <- head + variant.body:
			default:
				failures = append(failures, errors.New("previous request did not reach the far side"))
				return errors.Join(failures...)
			}
			c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
			if err != nil {
				return err
			}
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c, req); err != nil {
				_ = c.Close()
				return err
			}
			err = readChunkTrial(c, clientHTTP11, probe)
			_ = c.Close()
			if err != nil {
				failures = append(failures, fmt.Errorf("%s client, %s (route=%s): %w", proto, variant.name, route, err))
			}
		}
	}
	srv.Close()
	if err := errors.Join(http234ServerErrors(srv)...); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

// HTTP-13: terminal TRACE echo with forwarding flags and invalid authority.

func http234CheckTraceAnswer(raw []byte, endErr error, timedOut bool, wantBody string, forbidden ...string) error {
	if timedOut {
		return errors.New("client connection stayed open after the TRACE answer")
	}
	if len(raw) == 0 {
		return fmt.Errorf("no answer before connection ended (%v)", endErr)
	}
	if !errors.Is(endErr, io.EOF) && !isRuleReset(endErr) {
		return fmt.Errorf("TRACE connection ended with %v", endErr)
	}
	code, fields, body, err := http234ParseResponse(raw)
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("status: want 200, got %d", code)
	}
	ct := rawHeaderValues(fields, "Content-Type")
	if len(ct) != 1 || !strings.EqualFold(ct[0], "message/http") {
		return fmt.Errorf("Content-Type: want message/http, got %q", ct)
	}
	if !placeHasClose(fields) {
		return fmt.Errorf("Connection: want close, got %q", rawHeaderValues(fields, "Connection"))
	}
	for _, name := range []string{"Allow", "Via", "Proxy-Status", "Transfer-Encoding"} {
		if len(rawHeaderValues(fields, name)) != 0 {
			return fmt.Errorf("unexpected %s in TRACE response head: %q", name, rawHeaderValues(fields, name))
		}
	}
	cl := rawHeaderValues(fields, "Content-Length")
	if len(cl) != 1 || cl[0] != strconv.Itoa(len(wantBody)) {
		return fmt.Errorf("Content-Length: want %d, got %q", len(wantBody), cl)
	}
	if string(body) != wantBody {
		return fmt.Errorf("echo body does not match the screened received head (%d bytes, want %d)", len(body), len(wantBody))
	}
	for _, marker := range forbidden {
		if bytes.Contains(raw, []byte(marker)) {
			return fmt.Errorf("TRACE answer leaks forbidden bytes %q", marker)
		}
	}
	return nil
}

func runHTTP234TraceForwardingFlags(ctx context.Context, cc *CaseContext) error {
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	k, p, err := ruleKDCAndProxy(ctx, cc, up.Addr, "-forwarded", "-x-forwarded-for")
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()

	const secret = "http234-trace-hidden"
	const request = "TRACE http://example.com/http234-forwarded HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Max-Forwards: 0\r\n" +
		"Forwarded: for=_received;proto=https\r\n" +
		"X-Forwarded-For: prior-hop\r\n" +
		"X-Forwarded-Proto: https\r\n" +
		"X-Forwarded-Host: prior.example\r\n" +
		"X-Safe: keep  spacing\r\n" +
		"X-Forwarded-Authorization: " + secret + "\r\n" +
		"\r\n"
	wantBody := strings.Replace(request, "X-Forwarded-Authorization: "+secret+"\r\n", "", 1)
	c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, request); err != nil {
		_ = c.Close()
		return err
	}
	raw, endErr, timedOut := readAllClient(c, 6*time.Second)
	_ = c.Close()
	if err := http234CheckTraceAnswer(raw, endErr, timedOut, wantBody, secret); err != nil {
		return fmt.Errorf("terminal TRACE with forwarding flags: %w; raw %s", err, rawSnippet(raw, 256))
	}
	if got := len(up.Requests()); got != 0 {
		return fmt.Errorf("forwarded terminal TRACE: upstream saw %d request(s)", got)
	}
	return nil
}

func runHTTP234TraceInvalidAuthority(ctx context.Context, cc *CaseContext, target bool) error {
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	k, p, err := ruleKDCAndProxy(ctx, cc, up.Addr)
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()

	const marker = "http234-refusal-marker"
	type trial struct{ name, request string }
	var trials []trial
	if target {
		trials = []trial{
			{"bad-port", "TRACE http://example.com:bad/http234 HTTP/1.1\r\nHost: example.com\r\nMax-Forwards: 0\r\nX-Probe: " + marker + "\r\n\r\n"},
			{"unclosed-bracket", "TRACE http://[::1/http234 HTTP/1.1\r\nHost: example.com\r\nMax-Forwards: 0\r\nX-Probe: " + marker + "\r\n\r\n"},
		}
	} else {
		trials = []trial{
			{"missing-host", "TRACE http://example.com/http234 HTTP/1.1\r\nMax-Forwards: 0\r\nX-Probe: " + marker + "\r\n\r\n"},
			{"userinfo-host", "TRACE http://example.com/http234 HTTP/1.1\r\nHost: " + uriInfo + "@host\r\nMax-Forwards: 0\r\nX-Probe: " + marker + "\r\n\r\n"},
			{"bad-port-host", "TRACE http://example.com/http234 HTTP/1.1\r\nHost: example.com:abc\r\nMax-Forwards: 0\r\nX-Probe: " + marker + "\r\n\r\n"},
		}
	}
	var failures []error
	for _, tc := range trials {
		c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
		if err != nil {
			return err
		}
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(c, tc.request); err != nil {
			_ = c.Close()
			return err
		}
		raw, endErr, timedOut := readAllClient(c, 6*time.Second)
		_ = c.Close()
		if err := http234CheckProxyErrorAnswer(raw, endErr, timedOut, 400, "http_request_error", marker); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w; raw %s", tc.name, err, rawSnippet(raw, 256)))
		}
	}
	if got := len(up.Requests()); got != 0 {
		failures = append(failures, fmt.Errorf("invalid TRACE reached upstream: %d request(s)", got))
	}
	return errors.Join(failures...)
}

func init() {
	for _, route := range []string{"upstream", "direct", "connect"} {
		registerCoded(CodedCase{
			ID:        "http234-bare-cr-response-" + route,
			Catalogue: "STD-E11",
			Parallel:  true,
			Catches:   "accepts or relays a bare CR in an interim or final response head instead of answering 502 http_protocol_error",
			Run: func(ctx context.Context, cc *CaseContext) error {
				return runHTTP234BareCR(ctx, cc, route)
			},
		})
	}
	for _, route := range []string{"upstream", "direct"} {
		registerCoded(CodedCase{
			ID:        "http234-chunk-lf-" + route,
			Catalogue: "STD-E11",
			Parallel:  true,
			Catches:   "accepts LF on a response chunk-size line, chunk extension, last chunk or chunk-data terminator, or completes or corrupts the client answer instead of cutting it",
			Run: func(ctx context.Context, cc *CaseContext) error {
				return runHTTP234ChunkLF(ctx, cc, route)
			},
		})
	}
	registerCoded(CodedCase{
		ID:        "http234-listener-hostname",
		Catalogue: "FEAT-CLI-12",
		Parallel:  true,
		Catches:   "warns for a loopback host-name bind, or fails to serve on it",
		Run: func(ctx context.Context, cc *CaseContext) error {
			return checkListener(ctx, cc, "localhost", 0)
		},
	})
	registerCoded(CodedCase{
		ID:        "http234-listener-ipv6-wildcard-warning",
		Catalogue: "FEAT-CLI-12",
		Parallel:  true,
		Catches:   "fails to log exactly one -allowed-ips warning for an IPv6 wildcard listener or stops serving",
		Run: func(ctx context.Context, cc *CaseContext) error {
			return checkListener(ctx, cc, "::", 1)
		},
	})
	registerCoded(CodedCase{
		ID:        "http234-listener-ipv6-wildcard-allowlist",
		Catalogue: "FEAT-CLI-12",
		Parallel:  true,
		Catches:   "warns for an IPv6 wildcard listener with an explicit -allowed-ips",
		Run: func(ctx context.Context, cc *CaseContext) error {
			return checkListener(ctx, cc, "::", 0, "-allowed-ips", net.IPv6loopback.String())
		},
	})
	registerCoded(CodedCase{
		ID:        "http234-trace-forwarding-flags",
		Catalogue: "STD-G1.2",
		Parallel:  true,
		Catches:   "adds or replaces forwarding fields in a terminal TRACE echo, leaks a screened field, or forwards the TRACE",
		Run:       runHTTP234TraceForwardingFlags,
	})
	registerCoded(CodedCase{
		ID:        "http234-trace-invalid-host",
		Catalogue: "STD-C8",
		Parallel:  true,
		Catches:   "answers terminal TRACE with an invalid or missing Host authority by echoing or forwarding instead of 400 http_request_error",
		Run: func(ctx context.Context, cc *CaseContext) error {
			return runHTTP234TraceInvalidAuthority(ctx, cc, false)
		},
	})
	registerCoded(CodedCase{
		ID:        "http234-trace-invalid-target",
		Catalogue: "FEAT-ERRORS-8",
		Parallel:  true,
		Catches:   "answers terminal TRACE with a malformed target authority by echoing or forwarding instead of 400 http_request_error",
		Run: func(ctx context.Context, cc *CaseContext) error {
			return runHTTP234TraceInvalidAuthority(ctx, cc, true)
		},
	})
}
