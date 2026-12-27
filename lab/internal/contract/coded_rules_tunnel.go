package contract

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// This file holds conformance cases for the tunnel rules in
// lab/spec/rules/tunnel.md for which the older contract had no check.
// Each case names the sentence of its rule that it enforces and accepts the
// rule's Freedom and Undecided clauses.

func ruleKDCAndProxy(ctx context.Context, cc *CaseContext, upstream string, flags ...string) (*env.KDC, *env.Proxy, error) {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return nil, nil, err
	}
	p, err := cc.startProxy(ctx, k, upstream, nil, flags...)
	if err != nil {
		_ = k.Stop()
		return nil, nil, err
	}
	return k, p, nil
}

func dialRuleProxy(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", addr)
}

func closeRuleReset(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
}

func isRuleTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isRuleReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE)
}

func rawSnippet(data []byte, max int) string {
	if max <= 0 {
		max = 512
	}
	if len(data) > max {
		return fmt.Sprintf("%q ... (%d bytes)", data[:max], len(data))
	}
	return fmt.Sprintf("%q", data)
}

func rawTailHex(data []byte, max int) string {
	if max <= 0 {
		max = 64
	}
	if len(data) > max {
		data = data[len(data)-max:]
	}
	return fmt.Sprintf("% x", data)
}

func ruleHeaderValues(fields []HeaderField, name string) []string {
	var out []string
	for _, f := range fields {
		if strings.EqualFold(f.Name, name) {
			out = append(out, f.Value)
		}
	}
	return out
}

func ruleHeaderJoined(fields []HeaderField, name string) string {
	return strings.Join(ruleHeaderValues(fields, name), ", ")
}

// checkOwnError checks the last member of Proxy-Status, which is the one of the
// proxy next to the client (RFC 9209 §2). An earlier member does not make up
// for a last one that says something else.
func checkOwnError(fields []HeaderField, want string) error {
	members := ptProxyStatusMembers(fields)
	if len(members) == 0 {
		return fmt.Errorf("no Proxy-Status, want error=%s", want)
	}
	raw := members[len(members)-1]
	last, err := ptParseStatusMember(raw)
	if err != nil {
		return err
	}
	if !strings.EqualFold(last.name, "spnego-proxy") || last.params["error"] != want {
		return fmt.Errorf("the last member of Proxy-Status is %q, want spnego-proxy with error=%s (whole value %q)", raw, want, ruleHeaderJoined(fields, "Proxy-Status"))
	}
	return nil
}

// checkReceived407 checks the row of TUNNEL-6 for a refusal after a 407.
func checkReceived407(fields []HeaderField) error {
	if err := checkOwnError(fields, "proxy_internal_error"); err != nil {
		return err
	}
	members := ptProxyStatusMembers(fields)
	last, err := ptParseStatusMember(members[len(members)-1])
	if err != nil {
		return err
	}
	if got := last.params["received-status"]; got != "407" {
		return fmt.Errorf("the last member of Proxy-Status is %q, want received-status=407", last.raw)
	}
	return nil
}

type rawHTTPResponse struct {
	status int
	fields []HeaderField
	body   []byte
	// bodyComplete is false when the connection ended inside a framed body.
	bodyComplete bool
}

// parseRawHTTPResponses parses every response head present in raw. A body that
// ends early marks that response incomplete and stops parsing; malformed bytes
// after a complete response are returned as an error.
func parseRawHTTPResponses(raw []byte, connect bool) ([]rawHTTPResponse, error) {
	rd := bytes.NewReader(raw)
	br := bufio.NewReader(rd)
	var out []rawHTTPResponse
	for {
		if _, err := br.Peek(1); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, err
		}
		line, err := readLineLimited(br, 1<<20)
		if err != nil {
			return out, fmt.Errorf("trailing bytes are not a response status line: %w (raw %s)", err, rawSnippet(raw, 512))
		}
		_, code, _, err := parseStatusLine(line)
		if err != nil {
			return out, fmt.Errorf("trailing bytes are not a response status line: %w (raw %s)", err, rawSnippet(raw, 512))
		}
		fields, _, err := parseFields(br)
		if err != nil {
			return out, fmt.Errorf("response headers: %w (raw %s)", err, rawSnippet(raw, 512))
		}
		resp := rawHTTPResponse{status: code, fields: fields, bodyComplete: true}
		noBody := (code >= 100 && code < 200) || code == 204 || code == 304 || (connect && code >= 200 && code < 300)
		if !noBody {
			switch {
			case hasChunkedHeader(fields):
				body, _, cherr := parseChunked(br)
				resp.body = body
				resp.bodyComplete = cherr == nil
				out = append(out, resp)
				if cherr != nil {
					return out, nil
				}
			default:
				n, ok, lerr := contentLength(fields)
				if lerr != nil {
					return out, fmt.Errorf("client response Content-Length: %v (raw %s)", lerr, rawSnippet(raw, 512))
				}
				if ok {
					if n > 64<<20 {
						return out, fmt.Errorf("client response body too large: %d", n)
					}
					body := make([]byte, n)
					_, rerr := io.ReadFull(br, body)
					if rerr != nil {
						resp.body = body[:0]
						resp.bodyComplete = false
						out = append(out, resp)
						return out, nil
					}
					resp.body = body
					out = append(out, resp)
				} else {
					rest, rerr := io.ReadAll(br)
					if rerr != nil {
						resp.body = rest
						resp.bodyComplete = false
						out = append(out, resp)
						return out, nil
					}
					resp.body = rest
					out = append(out, resp)
					return out, nil
				}
			}
			continue
		}
		out = append(out, resp)
	}
}

func finalHTTPResponses(responses []rawHTTPResponse) []rawHTTPResponse {
	var out []rawHTTPResponse
	for _, r := range responses {
		if r.status >= 100 && r.status < 200 && r.status != 101 {
			continue
		}
		out = append(out, r)
	}
	return out
}

// readAllFrom reads from r until it ends or conn's deadline passes. On a
// timeout it returns timedOut true and the bytes seen so far.
func readAllFrom(conn net.Conn, r io.Reader, timeout time.Duration) (raw []byte, endErr error, timedOut bool) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			raw = append(raw, buf[:n]...)
		}
		if err == nil {
			continue
		}
		if isRuleTimeout(err) {
			return raw, err, true
		}
		return raw, err, false
	}
}

func readAllClient(conn net.Conn, timeout time.Duration) (raw []byte, endErr error, timedOut bool) {
	return readAllFrom(conn, conn, timeout)
}

// closedFinal checks everything that a client has read up to the end of its
// connection: TUNNEL-4 "An exchange has at most one final answer", with its
// whole body, and TUNNEL-8, by which the proxy then makes its own end. Interim
// 1xx responses other than 101 may be passed on or withheld.
func closedFinal(raw []byte, endErr error, timedOut bool) (rawHTTPResponse, error) {
	switch {
	case timedOut:
		return rawHTTPResponse{}, fmt.Errorf("the connection stayed open after the CONNECT; raw bytes %s", rawSnippet(raw, 512))
	case len(raw) == 0:
		return rawHTTPResponse{}, fmt.Errorf("no answer before the connection ended (%v)", endErr)
	}
	responses, err := parseRawHTTPResponses(raw, true)
	if err != nil {
		return rawHTTPResponse{}, fmt.Errorf("%w; raw bytes %s", err, rawSnippet(raw, 512))
	}
	finals := finalHTTPResponses(responses)
	if len(finals) != 1 {
		return rawHTTPResponse{}, fmt.Errorf("want exactly one final answer, got %d (%d response heads in all); raw bytes %s", len(finals), len(responses), rawSnippet(raw, 512))
	}
	if !finals[0].bodyComplete {
		return finals[0], fmt.Errorf("the connection ended (%v) before the body that the header announces was complete; raw bytes %s", endErr, rawSnippet(raw, 512))
	}
	if !errors.Is(endErr, io.EOF) {
		return finals[0], fmt.Errorf("the connection ended with %v after the refusal, want an ordinary end; raw bytes %s", endErr, rawSnippet(raw, 512))
	}
	return finals[0], nil
}

// checkOneFinalErrorAnswer enforces the status and the Proxy-Status error of
// the TUNNEL-6 cause table, and that the refusal is whole and the last thing on
// the connection.
func checkOneFinalErrorAnswer(conn net.Conn, wantStatus int, wantToken string, timeout time.Duration) error {
	raw, endErr, timedOut := readAllClient(conn, timeout)
	final, err := closedFinal(raw, endErr, timedOut)
	if err != nil {
		return err
	}
	if final.status != wantStatus {
		return fmt.Errorf("status: want %d, got %d (Proxy-Status %q); raw bytes %s",
			wantStatus, final.status, ruleHeaderJoined(final.fields, "Proxy-Status"), rawSnippet(raw, 512))
	}
	if wantToken != "" {
		return checkOwnError(final.fields, wantToken)
	}
	return nil
}

type ruleServer struct {
	addr      string
	ln        net.Listener
	closed    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	accepted  int
	errs      []string
}

func startRuleServer(handler func(s *ruleServer, idx int, c net.Conn)) (*ruleServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, notMeasured("start the far side: %w", err)
	}
	s := &ruleServer{
		addr:   ln.Addr().String(),
		ln:     ln,
		closed: make(chan struct{}),
		conns:  make(map[net.Conn]struct{}),
	}
	s.wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			select {
			case <-s.closed: // Close has swept the connections already
				s.mu.Unlock()
				_ = c.Close()
				return
			default:
			}
			idx := s.accepted
			s.accepted++
			s.conns[c] = struct{}{}
			s.mu.Unlock()
			s.wg.Go(func() {
				defer func() {
					_ = c.Close()
					s.mu.Lock()
					delete(s.conns, c)
					s.mu.Unlock()
				}()
				handler(s, idx, c)
			})
		}
	})
	return s, nil
}

func (s *ruleServer) Addr() string { return s.addr }

func (s *ruleServer) Done() <-chan struct{} { return s.closed }

func (s *ruleServer) Accepted() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepted
}

func (s *ruleServer) AddErr(format string, args ...any) {
	s.mu.Lock()
	s.errs = append(s.errs, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

func (s *ruleServer) Errors() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.errs...)
}

func (s *ruleServer) Close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
	})
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func ruleBufferContains(data, marker []byte) bool {
	return bytes.Contains(data, marker)
}

// ---------------------------------------------------------------------------
// TUNNEL-2

// TUNNEL-2 rule sentences enforced here:
//   - "Always: a CONNECT is not admitted if it has a `Transfer-Encoding`
//     field, or a `Content-Length` field other than one field line that holds
//     one number with the value 0."
//   - "In the end: a CONNECT that fails this is refused with 400, whatever
//     else is wrong with it."
//   - TUNNEL-4: "Always: the proxy contacts nobody because of a CONNECT that
//     is not admitted, neither the far side nor the KDC."
//   - "Freedom: The body of the 400."
func runRuleTunnel2(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()

	bad := []struct {
		name string
		req  string
	}{
		{"Transfer-Encoding", "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		{"Content-Length-5", "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 5\r\n\r\nhello"},
		{"two-Content-Length-fields", "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"},
		{"both framing fields", "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n"},
		{"Transfer-Encoding-with-forbidden-port", "CONNECT example.com:25 HTTP/1.1\r\nHost: example.com:25\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
	}
	refused := func(req string) error {
		up, err := StartRecordingUpstream()
		if err != nil {
			return err
		}
		defer up.Close()
		p, err := cc.startProxy(ctx, k, up.Addr, nil)
		if err != nil {
			return fmt.Errorf("start proxy: %w", err)
		}
		defer p.Stop()
		// Let a lazy proxy settle so counts include only this CONNECT's effect.
		if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
			return err
		}
		seen := countKDC(relay)
		conns0, reqs0 := up.Connections(), len(up.Requests())
		conn, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
		if err != nil {
			return fmt.Errorf("dial proxy: %w", err)
		}
		defer conn.Close()
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(conn, req); err != nil {
			return fmt.Errorf("write CONNECT: %w", err)
		}
		errs := []error{checkOneFinalErrorAnswer(conn, 400, "", 2*time.Second)}
		_ = conn.Close()
		errs = append(errs, silentKDC(ctx, relay, seen, "a CONNECT that TUNNEL-2 refuses"))
		if up.Connections() != conns0 || len(up.Requests()) != reqs0 {
			errs = append(errs, fmt.Errorf("upstream proxy contacted for a CONNECT that TUNNEL-2 refuses: connections %d->%d requests %d->%d",
				conns0, up.Connections(), reqs0, len(up.Requests())))
		}
		return errors.Join(errs...)
	}
	var failures []error
	for _, tc := range bad {
		if err := refused(tc.req); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", tc.name, err))
		}
	}

	// One Content-Length field "0" declares nothing and is admitted.
	up, err := StartRecordingUpstream()
	if err != nil {
		return errors.Join(append(failures, err)...)
	}
	defer up.Close()
	up.OnRequest = func(req *Message) []byte {
		return []byte("HTTP/1.1 200 Connection Established\r\n\r\n")
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil)
	if err != nil {
		return errors.Join(append(failures, err)...)
	}
	defer p.Stop()
	conn, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
	if err != nil {
		return errors.Join(append(failures, err)...)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 0\r\n\r\n"); err != nil {
		failures = append(failures, fmt.Errorf("Content-Length-0 admitted: write: %w", err))
	} else {
		resp, err := ReadResponse(bufio.NewReader(conn), true)
		if err != nil {
			failures = append(failures, fmt.Errorf("Content-Length-0 admitted: read response: %w", err))
		} else if resp.StatusCode != 200 {
			failures = append(failures, fmt.Errorf("Content-Length-0 admitted: status want 200, got %d", resp.StatusCode))
		} else {
			reqs := up.Requests()
			if len(reqs) != 1 || reqs[0].Method != "CONNECT" || !ptSameTarget(reqs[0].Target, "example.com:443") {
				var got []string
				for _, r := range reqs {
					got = append(got, r.Method+" "+r.Target)
				}
				failures = append(failures, fmt.Errorf("Content-Length-0 admitted: upstream requests want one CONNECT example.com:443, got %v", got))
			}
		}
	}
	return errors.Join(failures...)
}

// ---------------------------------------------------------------------------
// TUNNEL-5 and TUNNEL-6

type connectAnswerSubcase struct {
	name   string
	status int
	token  string
	action func(u *ruleServer, c net.Conn) error
}

func ruleWaitRelease(u *ruleServer) error {
	<-u.Done()
	return nil
}

func connectAnswerSubcases(includeUnusable, includeLost bool) []connectAnswerSubcase {
	var out []connectAnswerSubcase
	if includeUnusable {
		out = append(out,
			connectAnswerSubcase{
				name: "garbage-response", status: 502, token: "http_protocol_error",
				action: func(u *ruleServer, c net.Conn) error {
					if _, err := io.WriteString(c, "GARBAGE\r\n\r\n"); err != nil {
						return err
					}
					return ruleWaitRelease(u)
				},
			},
			connectAnswerSubcase{
				name: "101-response", status: 502, token: "http_protocol_error",
				action: func(u *ruleServer, c net.Conn) error {
					_, err := io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
					if err != nil {
						return err
					}
					return ruleWaitRelease(u)
				},
			},
			connectAnswerSubcase{
				name: "http10-with-transfer-encoding", status: 502, token: "http_protocol_error",
				action: func(u *ruleServer, c net.Conn) error {
					if _, err := io.WriteString(c, "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"); err != nil {
						return err
					}
					return ruleWaitRelease(u)
				},
			},
			connectAnswerSubcase{
				name: "http10-103-with-transfer-encoding", status: 502, token: "http_protocol_error",
				action: func(u *ruleServer, c net.Conn) error {
					if _, err := io.WriteString(c, "HTTP/1.0 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\n"); err != nil {
						return err
					}
					return ruleWaitRelease(u)
				},
			},
			connectAnswerSubcase{
				name: "403-with-conflicting-content-length", status: 502, token: "http_protocol_error",
				action: func(u *ruleServer, c net.Conn) error {
					if _, err := io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx"); err != nil {
						return err
					}
					return ruleWaitRelease(u)
				},
			},
			connectAnswerSubcase{
				name: "103-with-conflicting-content-length", status: 502, token: "http_protocol_error",
				action: func(u *ruleServer, c net.Conn) error {
					if _, err := io.WriteString(c, "HTTP/1.1 103 Early Hints\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"); err != nil {
						return err
					}
					return ruleWaitRelease(u)
				},
			},
		)
	}
	if includeLost {
		out = append(out,
			connectAnswerSubcase{
				name: "closes-before-whole-header", status: 502, token: "connection_terminated",
				action: func(u *ruleServer, c net.Conn) error {
					// A partial header section followed by FIN.
					_, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Le")
					return err
				},
			},
			connectAnswerSubcase{
				name: "resets-before-answer", status: 502, token: "connection_terminated",
				action: func(u *ruleServer, c net.Conn) error {
					closeRuleReset(c)
					return nil
				},
			},
		)
	}
	return out
}

func runConnectAnswerCase(ctx context.Context, cc *CaseContext, subcases []connectAnswerSubcase) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var failures []error
	for _, sc := range subcases {
		u, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
			if idx != 0 {
				s.AddErr("unexpected upstream connection #%d", idx+1)
				return
			}
			_ = c.SetDeadline(time.Now().Add(8 * time.Second))
			br := bufio.NewReader(c)
			req, err := ReadRequest(br, true)
			if err != nil {
				s.AddErr("read CONNECT: %v", err)
				return
			}
			if req.Method != "CONNECT" {
				s.AddErr("upstream received method %q, want CONNECT", req.Method)
				return
			}
			_ = c.SetDeadline(time.Time{})
			if err := sc.action(s, c); err != nil {
				s.AddErr("reply script: %v", err)
			}
		})
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: start upstream: %w", sc.name, err))
			continue
		}
		p, err := cc.startProxy(ctx, k, u.Addr(), nil)
		if err != nil {
			u.Close()
			failures = append(failures, fmt.Errorf("%s: start proxy: %w", sc.name, err))
			continue
		}
		conn, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
		if err != nil {
			_ = p.Stop()
			u.Close()
			failures = append(failures, fmt.Errorf("%s: dial proxy: %w", sc.name, err))
			continue
		}
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
			_ = conn.Close()
			_ = p.Stop()
			u.Close()
			failures = append(failures, fmt.Errorf("%s: write CONNECT: %w", sc.name, err))
			continue
		}
		checkErr := checkOneFinalErrorAnswer(conn, sc.status, sc.token, 2500*time.Millisecond)
		_ = conn.Close()
		u.Close()
		_ = p.Stop()
		if errs := u.Errors(); len(errs) > 0 {
			checkErr = errors.Join(checkErr, fmt.Errorf("upstream script: %s", strings.Join(errs, "; ")))
		}
		if checkErr != nil {
			failures = append(failures, fmt.Errorf("%s: %w", sc.name, checkErr))
		}
	}
	return errors.Join(failures...)
}

// TUNNEL-5 rule sentence enforced here:
//   - "Always: it takes each whole header section by the first row that fits."
//     The rows tested are invalid HTTP/1.x, 101, HTTP/1.0 with
//     Transfer-Encoding (including a 1xx), and a non-2xx with an invalid or
//     conflicting Content-Length; each is an unusable answer.
//   - TUNNEL-6: "The upstream proxy sends an unusable answer | 502 |
//     error=http_protocol_error."
//
// The 502 status, error type, and exactly one final answer also enforce
// TUNNEL-4 "An exchange has at most one final answer."
func runRuleTunnel5(ctx context.Context, cc *CaseContext) error {
	return runConnectAnswerCase(ctx, cc, connectAnswerSubcases(true, false))
}

// TUNNEL-6 rule sentences enforced here:
//   - "The connection is lost after its set-up, a borrowed idle one included:
//     the upstream proxy ends its sending before a whole final header section,
//     or the far side aborts before the commit, and the proxy has read neither
//     a challenge (TUNNEL-7) nor a refusal (TUNNEL-9) to the last CONNECT |
//     502 | error=connection_terminated."
//   - "The upstream proxy sends an unusable answer | 502 |
//     error=http_protocol_error."
//   - "An exchange has at most one final answer" (TUNNEL-4).
func runRuleTunnel6(ctx context.Context, cc *CaseContext) error {
	subs := connectAnswerSubcases(false, true)
	// Include one unusable answer so TUNNEL-6's own unusable-answer row is
	// also checked in this case.
	subs = append(subs, connectAnswerSubcase{
		name: "unusable-garbage-response", status: 502, token: "http_protocol_error",
		action: func(u *ruleServer, c net.Conn) error {
			if _, err := io.WriteString(c, "GARBAGE\r\n\r\n"); err != nil {
				return err
			}
			return ruleWaitRelease(u)
		},
	})
	return runConnectAnswerCase(ctx, cc, subs)
}

// ---------------------------------------------------------------------------
// TUNNEL-8

// TUNNEL-8 rule sentences enforced here:
//   - "Always: once the proxy has refused, no byte that follows the header
//     section of the CONNECT causes an answer, a contact or a request."
//   - "In the end: the final drain of the client connection starts when the
//     whole refusal is passed on."
//   - "Undecided: ... A test judges the refusal only if the client stopped
//     sending before F was over." The client sends once and then reads.
//
// The stance on the end is TUNNEL-9/8's FIN after the whole passed refusal.
func runRuleTunnel8(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx != 0 {
			// An idle connection that no request causes is free under
			// TUNNEL-4 Freedom; bytes that form a request are not.
			_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			buf := make([]byte, 512)
			n, err := c.Read(buf)
			if n > 0 {
				s.AddErr("upstream contacted after the passed-on refusal: %s", rawSnippet(buf[:n], 512))
				return
			}
			if err != nil && !isRuleTimeout(err) {
				return
			}
			return
		}
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		br := bufio.NewReader(c)
		req, err := ReadRequest(br, true)
		if err != nil {
			s.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			s.AddErr("upstream method %q, want CONNECT", req.Method)
			return
		}
		// Stage the whole refusal so the client can observe that the FIN
		// comes after the complete body, not before it.
		if _, err := io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\ndeni"); err != nil {
			s.AddErr("write refusal head: %v", err)
			return
		}
		select {
		case <-s.Done():
			return
		case <-time.After(120 * time.Millisecond):
		}
		if _, err := io.WriteString(c, "ed"); err != nil {
			s.AddErr("write refusal body: %v", err)
			return
		}
		// Keep the upstream connection alive and watch for any later request
		// on the same connection as well.
		_ = c.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
		buf := make([]byte, 512)
		for {
			n, rerr := br.Read(buf)
			if n > 0 {
				s.AddErr("upstream received bytes after the refusal: %s", rawSnippet(buf[:n], 512))
				return
			}
			if rerr != nil {
				if isRuleTimeout(rerr) {
					return
				}
				return
			}
		}
	})
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr(), nil)
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	const pipelined = "GET http://example.com/smuggled HTTP/1.1\r\nHost: example.com\r\n\r\n"
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"+pipelined); err != nil {
		return fmt.Errorf("write CONNECT and pipelined GET: %w", err)
	}
	raw, endErr, timedOut := readAllClient(conn, 3*time.Second)
	if timedOut {
		return fmt.Errorf("connection stayed open %s after the passed-on refusal; raw bytes %s", 3*time.Second, rawSnippet(raw, 1024))
	}
	responses, perr := parseRawHTTPResponses(raw, true)
	if perr != nil {
		return fmt.Errorf("%w; raw bytes %s", perr, rawSnippet(raw, 1024))
	}
	finals := finalHTTPResponses(responses)
	if len(finals) != 1 {
		return fmt.Errorf("want exactly one final refusal and no answer to the pipelined GET, got %d finals from %d heads; raw bytes %s",
			len(finals), len(responses), rawSnippet(raw, 1024))
	}
	if finals[0].status != 403 {
		return fmt.Errorf("refusal status: want 403, got %d; raw bytes %s", finals[0].status, rawSnippet(raw, 1024))
	}
	if string(finals[0].body) != "denied" {
		return fmt.Errorf("refusal body: want whole %q, got %q; raw bytes %s", "denied", string(finals[0].body), rawSnippet(raw, 1024))
	}
	if !errors.Is(endErr, io.EOF) {
		return fmt.Errorf("client connection ended with %v, want FIN (EOF) after the whole refusal; raw bytes %s", endErr, rawSnippet(raw, 1024))
	}
	// The final drain reads what the client still sends. A proxy that closes at
	// once answers it with a reset, which can erase the refusal. Older versions
	// drain for 0.9 s only (spec/DIFFERENCES.md), so the case does not go on for F.
	for started := time.Now(); time.Since(started) < 700*time.Millisecond; time.Sleep(100 * time.Millisecond) {
		_ = conn.SetWriteDeadline(time.Now().Add(ptTol))
		if _, err := io.WriteString(conn, "late"); err != nil {
			return fmt.Errorf("the client could send for only %s after the refusal, before the final drain of 5 s was over: %w",
				time.Since(started).Round(time.Millisecond), err)
		}
	}
	if errs := up.Errors(); len(errs) > 0 {
		return fmt.Errorf("TUNNEL-8: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ---------------------------------------------------------------------------
// TUNNEL-9

func checkTunnel9Cut(label string, raw []byte, endErr error) error {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	if idx < 0 {
		return fmt.Errorf("%s: no response header section before end (%v); raw bytes %s", label, endErr, rawSnippet(raw, 1024))
	}
	head := raw[:idx+4]
	br := bufio.NewReader(bytes.NewReader(head))
	line, err := readLineLimited(br, 1<<20)
	if err != nil {
		return fmt.Errorf("%s: read status line: %w; raw bytes %s", label, err, rawSnippet(raw, 1024))
	}
	_, status, _, err := parseStatusLine(line)
	if err != nil || status != 403 {
		return fmt.Errorf("%s: status line %q (err %v), want 403; raw bytes %s", label, line, err, rawSnippet(raw, 1024))
	}
	fields, _, err := parseFields(br)
	if err != nil {
		return fmt.Errorf("%s: parse headers: %w; raw bytes %s", label, err, rawSnippet(raw, 1024))
	}
	body := raw[idx+4:]
	if hasChunkedHeader(fields) {
		incomplete, detail := chunkedIncomplete(body)
		if !incomplete {
			return fmt.Errorf("%s: refusal looks complete though upstream cut it (%s); raw bytes %s", label, detail, rawSnippet(raw, 1024))
		}
		decoded, derr := decodeChunkedPrefix(body)
		if derr != nil && !bytes.HasPrefix([]byte("deni"), decoded) {
			return fmt.Errorf("%s: chunked prefix: %v; raw bytes %s", label, derr, rawSnippet(raw, 1024))
		}
		if string(decoded) != "deni" {
			return fmt.Errorf("%s: decoded refusal prefix %q, want %q; raw bytes %s", label, string(decoded), "deni", rawSnippet(raw, 1024))
		}
		return nil
	}
	if n, ok, lerr := contentLength(fields); lerr != nil {
		return fmt.Errorf("%s: client response Content-Length: %v; raw bytes %s", label, lerr, rawSnippet(raw, 1024))
	} else if ok {
		if int64(len(body)) >= n {
			return fmt.Errorf("%s: refusal looks complete: Content-Length %d with %d body bytes; raw bytes %s", label, n, len(body), rawSnippet(raw, 1024))
		}
		if string(body) != "deni" {
			return fmt.Errorf("%s: refusal prefix %q, want %q; raw bytes %s", label, string(body), "deni", rawSnippet(raw, 1024))
		}
		return nil
	}
	// No length and no chunks: FIN means complete, so the proxy must reset.
	if string(body) != "deni" {
		return fmt.Errorf("%s: refusal prefix %q, want %q; raw bytes %s", label, string(body), "deni", rawSnippet(raw, 1024))
	}
	if errors.Is(endErr, io.EOF) {
		return fmt.Errorf("%s: no length or chunks, but the client saw FIN (EOF); TUNNEL-9 requires a reset; raw bytes %s", label, rawSnippet(raw, 1024))
	}
	if !isRuleReset(endErr) {
		return fmt.Errorf("%s: no length or chunks, connection ended with %v, want reset; raw bytes %s", label, endErr, rawSnippet(raw, 1024))
	}
	return nil
}

// TUNNEL-9 rule sentences enforced here:
//   - "Always: a refusal that is passed on has the upstream's status and a
//     prefix of the upstream's content."
//   - "Always: a refusal that is not passed on whole never looks complete,
//     however the exchange ends... If the client is not gone and was given
//     neither a length nor chunks, the proxy resets the connection."
//   - "The proxy gives the refusal up when the upstream proxy aborts or ends
//     its sending before the end of the message, when R > 0 passes while it
//     needs more of it..."
//
// Freedom: the transfer coding towards the client; the check interprets the
// client's own framing and accepts chunked/Content-Length/no-framing choices.
func runRuleTunnel9(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	framings := []struct {
		name string
		pre  string
	}{
		{"content-length", "HTTP/1.1 403 Forbidden\r\nContent-Length: 10\r\n\r\ndeni"},
		{"chunked", "HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndeni\r\n"},
		{"no-length-or-chunks", "HTTP/1.1 403 Forbidden\r\n\r\ndeni"},
	}
	var failures []error
	for _, fr := range framings {
		for _, stalled := range []bool{false, true} {
			label := fr.name + "/cut"
			if stalled {
				label = fr.name + "/stalled"
			}
			cut := make(chan struct{})
			var once sync.Once
			releaseCut := func() { once.Do(func() { close(cut) }) }
			var up *ruleServer
			up, err = startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
				if idx != 0 {
					s.AddErr("unexpected upstream connection #%d", idx+1)
					return
				}
				_ = c.SetDeadline(time.Now().Add(8 * time.Second))
				br := bufio.NewReader(c)
				req, err := ReadRequest(br, true)
				if err != nil {
					s.AddErr("read CONNECT: %v", err)
					return
				}
				if req.Method != "CONNECT" {
					s.AddErr("upstream method %q, want CONNECT", req.Method)
					return
				}
				_ = c.SetDeadline(time.Time{})
				if _, err := io.WriteString(c, fr.pre); err != nil {
					s.AddErr("write partial refusal: %v", err)
					return
				}
				if stalled {
					// Stay silent and open: R must make the proxy give up.
					_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
					buf := make([]byte, 64)
					n, rerr := c.Read(buf)
					if n > 0 {
						s.AddErr("proxy sent bytes to upstream after the refusal prefix: %s", rawSnippet(buf[:n], 256))
					}
					if rerr != nil && isRuleTimeout(rerr) {
						s.AddErr("proxy did not close the upstream connection within 4s of the stalled refusal body")
					}
					return
				}
				select {
				case <-s.Done():
					return
				case <-cut:
				}
				if fr.name == "no-length-or-chunks" {
					// FIN would make a no-length body whole; abort instead.
					closeRuleReset(c)
					return
				}
				// A plain FIN before the message end is the upstream ending
				// its sending before the message is complete.
			})
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: start upstream: %w", label, err))
				continue
			}
			flags := []string{"-response-timeout", "300ms"}
			if !stalled {
				flags = []string{"-response-timeout", "0"}
			}
			p, err := cc.startProxy(ctx, k, up.Addr(), nil, flags...)
			if err != nil {
				up.Close()
				failures = append(failures, fmt.Errorf("%s: start proxy: %w", label, err))
				continue
			}
			conn, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
			if err != nil {
				_ = p.Stop()
				up.Close()
				failures = append(failures, fmt.Errorf("%s: dial proxy: %w", label, err))
				continue
			}
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
				_ = conn.Close()
				_ = p.Stop()
				up.Close()
				failures = append(failures, fmt.Errorf("%s: write CONNECT: %w", label, err))
				continue
			}
			br := bufio.NewReader(conn)
			var raw []byte
			deadline := time.Now().Add(3 * time.Second)
			var readErr error
			for !ruleBufferContains(raw, []byte("deni")) {
				if time.Now().After(deadline) {
					readErr = errors.New("timed out waiting for refusal prefix")
					break
				}
				_ = conn.SetReadDeadline(time.Now().Add(time.Until(deadline)))
				buf := make([]byte, 4096)
				n, rerr := br.Read(buf)
				if n > 0 {
					raw = append(raw, buf[:n]...)
					if ruleBufferContains(raw, []byte("deni")) {
						break
					}
				}
				if rerr != nil {
					readErr = rerr
					break
				}
			}
			if readErr != nil {
				releaseCut()
				_ = conn.Close()
				_ = p.Stop()
				up.Close()
				failures = append(failures, fmt.Errorf("%s: client did not receive refusal prefix %q: %v; raw bytes %s",
					label, "deni", readErr, rawSnippet(raw, 1024)))
				continue
			}
			releaseCut()
			remaining := 4 * time.Second
			if !stalled {
				remaining = 2500 * time.Millisecond
			}
			_ = conn.SetReadDeadline(time.Now().Add(remaining))
			var endErr error
			timedOut := false
			for {
				buf := make([]byte, 32<<10)
				n, rerr := br.Read(buf)
				if n > 0 {
					raw = append(raw, buf[:n]...)
				}
				if rerr != nil {
					if isRuleTimeout(rerr) {
						timedOut = true
					}
					endErr = rerr
					break
				}
			}
			_ = conn.Close()
			up.Close()
			_ = p.Stop()
			if timedOut {
				failures = append(failures, fmt.Errorf("%s: connection stayed open %s after the cut/stall; raw bytes %s",
					label, remaining, rawSnippet(raw, 1024)))
				continue
			}
			if err := checkTunnel9Cut(label, raw, endErr); err != nil {
				failures = append(failures, err)
			}
			if errs := up.Errors(); len(errs) > 0 {
				failures = append(failures, fmt.Errorf("%s: upstream script: %s", label, strings.Join(errs, "; ")))
			}
		}
	}
	return errors.Join(failures...)
}

// ---------------------------------------------------------------------------
// TUNNEL-15

// waitProxyReceived proves that the proxy application has read the bytes sent
// on conn: the sender's send queue is empty (TIOCOUTQ 0) and the proxy's
// receive queue for that connection is empty, as TUNNEL-12 Undecided allows.
func waitProxyReceived(sender net.Conn, proxyLocalPort, proxyRemotePort int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastPending int
	var lastQ int64
	lastSeen := false
	for {
		pending, err := sendQueueBytes(sender)
		if err != nil {
			return notMeasured("TIOCOUTQ: %w", err)
		}
		lastPending = pending
		row, err := tcpSocket(proxyLocalPort, proxyRemotePort)
		if err != nil {
			return err
		}
		lastSeen = row != nil
		if row != nil {
			lastQ = row.rx
		}
		if pending == 0 && row != nil && row.rx == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return notMeasured("proxy had not received the bytes within %s (sender send queue %d, proxy rx_queue %d seen=%v)",
				timeout, lastPending, lastQ, lastSeen)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func runTunnelAbort(ctx context.Context, cc *CaseContext, k *env.KDC, direct bool, abortSide string) error {
	payload := []byte("ABORT-SIDE-DATA-0123456789")
	route := "upstream"
	if direct {
		route = "direct"
	}
	label := route + "/" + abortSide + "-aborts"
	type serverResult struct {
		got []byte
		end time.Time
		err error
	}
	resCh := make(chan serverResult, 1)
	arrived := make(chan struct{}) // closed when the client has got the payload
	var serverPort int
	up, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx != 0 {
			s.AddErr("unexpected far-side connection #%d", idx+1)
			return
		}
		if lp, ok := c.LocalAddr().(*net.TCPAddr); ok {
			serverPort = lp.Port
		}
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		br := bufio.NewReader(c)
		rest := payload
		if !direct {
			req, err := ReadRequest(br, true)
			if err != nil {
				resCh <- serverResult{err: fmt.Errorf("read CONNECT: %w", err)}
				return
			}
			if req.Method != "CONNECT" {
				resCh <- serverResult{err: fmt.Errorf("far side method %q, want CONNECT", req.Method)}
				return
			}
			first := []byte("HTTP/1.1 200 Connection Established\r\n\r\n")
			if abortSide == "far" {
				// In one write, so that the proxy has the payload when it has the
				// agreement, and need not read again before the abort.
				first, rest = append(first, payload...), nil
			}
			if _, err := c.Write(first); err != nil {
				resCh <- serverResult{err: fmt.Errorf("write 200: %w", err)}
				return
			}
		}
		if abortSide != "client" {
			if _, err := c.Write(rest); err != nil {
				resCh <- serverResult{err: fmt.Errorf("write payload: %w", err)}
				return
			}
			proxyLocal, ok := c.RemoteAddr().(*net.TCPAddr)
			if !ok {
				resCh <- serverResult{err: errors.New("far side has no TCP remote address")}
				return
			}
			if err := waitProxyReceived(c, proxyLocal.Port, serverPort, 2*time.Second); err != nil {
				resCh <- serverResult{err: err}
				return
			}
			if abortSide == "later-far" {
				select {
				case <-arrived:
				case <-time.After(3 * time.Second):
				}
			}
			end := time.Now()
			closeRuleReset(c)
			resCh <- serverResult{end: end}
			return
		}
		// The client will abort: read what the proxy drains to us.
		_ = c.SetReadDeadline(time.Time{})
		got, rerr := io.ReadAll(br)
		resCh <- serverResult{got: got, end: time.Now(), err: rerr}
	})
	if err != nil {
		return fmt.Errorf("%s: start far side: %w", label, err)
	}
	defer up.Close()
	flags := []string{"-connect-ports", "*"}
	if direct {
		flags = append(flags, "-noproxy", "*")
	}
	p, err := cc.startProxy(ctx, k, up.Addr(), nil, flags...)
	if err != nil {
		return fmt.Errorf("%s: start proxy: %w", label, err)
	}
	defer p.Stop()
	conn, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
	if err != nil {
		return fmt.Errorf("%s: dial proxy: %w", label, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	target := "example.com:443"
	if direct {
		target = up.Addr()
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return fmt.Errorf("%s: write CONNECT: %w", label, err)
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, true)
	if err != nil {
		return fmt.Errorf("%s: read CONNECT response: %w", label, err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: CONNECT status: want 200, got %d", label, resp.StatusCode)
	}
	if abortSide == "client" {
		if _, err := conn.Write(payload); err != nil {
			return fmt.Errorf("%s: client write tunnel payload: %w", label, err)
		}
		local, ok := conn.LocalAddr().(*net.TCPAddr)
		if !ok {
			return fmt.Errorf("%s: client has no local TCP address", label)
		}
		_, proxyPortStr, err := net.SplitHostPort(p.Addr)
		if err != nil {
			return err
		}
		proxyPort, err := strconv.Atoi(proxyPortStr)
		if err != nil {
			return err
		}
		if err := waitProxyReceived(conn, proxyPort, local.Port, 2*time.Second); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		abortAt := time.Now()
		closeRuleReset(conn)
		select {
		case res := <-resCh:
			if res.err != nil && !isRuleReset(res.err) && !errors.Is(res.err, io.EOF) {
				return fmt.Errorf("%s: far side read: %w", label, res.err)
			}
			if !bytes.HasPrefix(payload, res.got) {
				return fmt.Errorf("%s: far side received %s, want a prefix of the provably received payload %q",
					label, rawSnippet(res.got, 256), string(payload))
			}
			if !res.end.IsZero() && res.end.Sub(abortAt) > 6*time.Second {
				return fmt.Errorf("%s: far-side connection ended %s after the client abort, want within F+1s",
					label, res.end.Sub(abortAt).Round(time.Millisecond))
			}
		case <-time.After(6500 * time.Millisecond):
			return fmt.Errorf("%s: far-side connection did not end within F+1s after the client reset", label)
		}
	} else {
		var early []byte
		if abortSide == "later-far" {
			early = make([]byte, len(payload))
			if _, err := io.ReadFull(br, early); err != nil {
				return fmt.Errorf("%s: client read the payload before the abort: %w", label, err)
			}
			close(arrived)
		}
		raw, endErr, timedOut := readAllFrom(conn, br, 6*time.Second)
		raw = append(early, raw...)
		endAt := time.Now()
		if timedOut {
			return fmt.Errorf("%s: client connection stayed open %s after the far side reset; raw bytes %s",
				label, 6*time.Second, rawSnippet(raw, 512))
		}
		if !errors.Is(endErr, io.EOF) && !isRuleReset(endErr) {
			return fmt.Errorf("%s: client connection ended with %v, want FIN or reset", label, endErr)
		}
		select {
		case res := <-resCh:
			if res.err != nil {
				return fmt.Errorf("%s: far side: %w", label, res.err)
			}
			if !bytes.HasPrefix(payload, raw) {
				return fmt.Errorf("%s: client received %s (end %v), want a prefix of the provably received payload %q",
					label, rawSnippet(raw, 512), endErr, string(payload))
			}
			// A reset throws away what this case has not read yet, so the count of
			// the kernel decides whether there was more. It may count a FIN too.
			all, err := bytesReceived(conn)
			if err != nil {
				return fmt.Errorf("%s: %w", label, err)
			}
			if n := all - int64(len(resp.RawHead)); n > int64(len(payload))+1 {
				return fmt.Errorf("%s: %d bytes came through the tunnel to the client, but the far side sent only %d", label, n, len(payload))
			}
			if !res.end.IsZero() && endAt.Sub(res.end) > 6*time.Second {
				return fmt.Errorf("%s: client connection ended %s after the far-side reset, want within F+1s",
					label, endAt.Sub(res.end).Round(time.Millisecond))
			}
		case <-time.After(3 * time.Second):
			return fmt.Errorf("%s: far side did not finish its abort setup", label)
		}
	}
	if errs := up.Errors(); len(errs) > 0 {
		return fmt.Errorf("%s: far side script: %s", label, strings.Join(errs, "; "))
	}
	return nil
}

// TUNNEL-15 rule sentences enforced here:
//   - "When the client aborts before the commit or during a refusal, the proxy
//     stops the work for this exchange at once... It closes an upstream
//     connection that awaits an answer. It does not wait for R, for C or for a
//     word from the far side."
//   - "When a side aborts while the tunnel is open, the proxy closes that
//     side's connection at once. The final drain of the other connection, if
//     it is not closed yet, starts at the abort."
//   - "The proxy passes on what it holds for that side, and then makes its own
//     end..." Freedom: the proxy's own end towards the living side may be an
//     end of sending or a reset, so only delivery of the provably received
//     bytes and prompt closure of the other connection are judged.
func runRuleTunnel15(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var failures []error

	// Client resets while the upstream proxy is silent after CONNECT, with
	// -response-timeout 0: the upstream connection closes soon.
	{
		label := "silent-upstream/client-reset-response-timeout-0"
		reqSeen := make(chan struct{}, 1)
		closedCh := make(chan error, 1)
		up, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
			if idx != 0 {
				s.AddErr("unexpected upstream connection #%d", idx+1)
				return
			}
			_ = c.SetDeadline(time.Now().Add(6 * time.Second))
			br := bufio.NewReader(c)
			req, err := ReadRequest(br, true)
			if err != nil {
				closedCh <- fmt.Errorf("read CONNECT: %w", err)
				return
			}
			if req.Method != "CONNECT" {
				closedCh <- fmt.Errorf("upstream method %q, want CONNECT", req.Method)
				return
			}
			reqSeen <- struct{}{}
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 256)
			n, rerr := br.Read(buf)
			if n > 0 {
				closedCh <- fmt.Errorf("proxy sent %s after CONNECT while awaiting an answer (raw CONNECT head %q)",
					rawSnippet(buf[:n], 256), string(req.RawHead))
				return
			}
			if rerr != nil && isRuleTimeout(rerr) {
				closedCh <- fmt.Errorf("upstream connection stayed open 3s after the client reset with -response-timeout 0; upstream received raw CONNECT head %q and no further bytes",
					string(req.RawHead))
				return
			}
			closedCh <- nil
		})
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: start upstream: %w", label, err))
		} else {
			p, err := cc.startProxy(ctx, k, up.Addr(), nil, "-response-timeout", "0")
			if err != nil {
				up.Close()
				failures = append(failures, fmt.Errorf("%s: start proxy: %w", label, err))
			} else {
				conn, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
				if err != nil {
					failures = append(failures, fmt.Errorf("%s: dial proxy: %w", label, err))
				} else {
					if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
						failures = append(failures, fmt.Errorf("%s: write CONNECT: %w", label, err))
					} else {
						select {
						case <-reqSeen:
							abortAt := time.Now()
							closeRuleReset(conn)
							select {
							case err := <-closedCh:
								if err != nil {
									failures = append(failures, fmt.Errorf("%s: %w", label, err))
								} else if elapsed := time.Since(abortAt); elapsed > 3*time.Second {
									failures = append(failures, fmt.Errorf("%s: upstream closed after %s, want soon", label, elapsed.Round(time.Millisecond)))
								}
							case <-time.After(3500 * time.Millisecond):
								failures = append(failures, fmt.Errorf("%s: upstream connection did not close soon after the client reset", label))
							}
						case <-time.After(10 * time.Second):
							failures = append(failures, fmt.Errorf("%s: upstream proxy did not receive CONNECT", label))
						}
					}
					_ = conn.Close()
				}
				_ = p.Stop()
				up.Close()
			}
		}
	}

	for _, direct := range []bool{false, true} {
		for _, side := range []string{"client", "far"} {
			if err := runTunnelAbort(ctx, cc, k, direct, side); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

// ---------------------------------------------------------------------------
// TUNNEL-17

func farSideErrorName(token string) bool {
	switch token {
	case "dns_error", "connection_refused", "destination_ip_unroutable", "dns_timeout",
		"connection_timeout", "tls_protocol_error", "tls_certificate_error",
		"tls_alert_received", "connection_terminated", "http_protocol_error",
		"connection_read_timeout", "received-status":
		return true
	}
	return false
}

// TUNNEL-17 rule sentences enforced here:
//   - "Always: after SIGINT or SIGTERM no request is admitted."
//   - "Always: a CONNECT admitted before the signal goes on until D as if there
//     were no signal, with its commit, its second try and its limits. The
//     signal is no cause of a refusal for it."
//   - "Freedom: A request that is not admitted gets a 503 or a close without an
//     answer." (No other 4xx.)
func runRuleTunnel17(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var failures []error

	// Part A: a CONNECT demonstrably admitted before SIGTERM (the upstream
	// received it) waits upstream and must get its 200 before D, never a 503.
	{
		label := "signal-while-waiting-upstream"
		admitted := make(chan struct{}, 1)
		answerNow := make(chan struct{})
		tunnelSeen := make(chan error, 1)
		const banner = "SERVER-TUNNEL-BANNER"
		const clientTunnelData = "CLIENT-AFTER-STOP"
		up, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
			if idx != 0 {
				s.AddErr("unexpected upstream connection #%d", idx+1)
				return
			}
			_ = c.SetDeadline(time.Now().Add(8 * time.Second))
			br := bufio.NewReader(c)
			req, err := ReadRequest(br, true)
			if err != nil {
				tunnelSeen <- fmt.Errorf("read CONNECT: %w", err)
				return
			}
			if req.Method != "CONNECT" {
				tunnelSeen <- fmt.Errorf("upstream method %q, want CONNECT", req.Method)
				return
			}
			admitted <- struct{}{}
			<-answerNow
			if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"+banner); err != nil {
				// The 503 branch may close the upstream connection first.
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
			buf := make([]byte, 128)
			total := 0
			for total < len(clientTunnelData) {
				n, rerr := br.Read(buf)
				total += n
				if rerr != nil {
					tunnelSeen <- fmt.Errorf("read tunnel data after 200: got %d of %d bytes: %w", total, len(clientTunnelData), rerr)
					return
				}
			}
			tunnelSeen <- nil
		})
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: start upstream: %w", label, err))
		} else {
			p, err := cc.startProxy(ctx, k, up.Addr(), nil, "-drain-timeout", "5s")
			if err != nil {
				up.Close()
				failures = append(failures, fmt.Errorf("%s: start proxy: %w", label, err))
			} else {
				conn, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
				if err != nil {
					_ = p.Stop()
					up.Close()
					failures = append(failures, fmt.Errorf("%s: dial proxy: %w", label, err))
				} else {
					_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
					if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
						_ = conn.Close()
						_ = p.Stop()
						up.Close()
						failures = append(failures, fmt.Errorf("%s: write CONNECT: %w", label, err))
						goto partB
					}
					select {
					case <-admitted:
					case <-time.After(3 * time.Second):
						_ = conn.Close()
						_ = p.Stop()
						up.Close()
						failures = append(failures, fmt.Errorf("%s: upstream did not receive the admitted CONNECT", label))
						goto partB
					}
					signalAt := time.Now()
					if err := p.Signal(syscall.SIGTERM); err != nil {
						failures = append(failures, fmt.Errorf("%s: signal: %w", label, err))
					}
					time.Sleep(100 * time.Millisecond)
					close(answerNow)
					rc := &recordConn{Conn: conn}
					br := bufio.NewReader(rc)
					_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
					resp, rerr := ReadResponseFor(br, true, "CONNECT")
					answerAt := time.Now()
					if rerr != nil {
						failures = append(failures, fmt.Errorf("%s: admitted CONNECT got no 200 before D: %v; raw bytes %s",
							label, rerr, rawSnippet(rc.Bytes(), 1024)))
					} else if resp.StatusCode == 200 {
						if answerAt.Sub(signalAt) > 5*time.Second+time.Second {
							failures = append(failures, fmt.Errorf("%s: admitted tunnel 200 arrived %s after the signal, want before D=5s (+1s tolerance)",
								label, answerAt.Sub(signalAt).Round(time.Millisecond)))
						}
						if resp.Joined("Content-Length") != "" || resp.Joined("Transfer-Encoding") != "" {
							failures = append(failures, fmt.Errorf("%s: tunnel 2xx has framing headers CL=%q TE=%q; raw bytes %s",
								label, resp.Joined("Content-Length"), resp.Joined("Transfer-Encoding"), rawSnippet(rc.Bytes(), 1024)))
						}
						got := make([]byte, len(banner))
						_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
						if _, err := io.ReadFull(br, got); err != nil {
							failures = append(failures, fmt.Errorf("%s: tunnel banner after 200: %v; raw bytes %s",
								label, err, rawSnippet(rc.Bytes(), 1024)))
						} else if string(got) != banner {
							failures = append(failures, fmt.Errorf("%s: tunnel banner %q, want %q", label, string(got), banner))
						} else if _, err := io.WriteString(conn, clientTunnelData); err != nil {
							failures = append(failures, fmt.Errorf("%s: write tunnel data: %w", label, err))
						} else {
							select {
							case err := <-tunnelSeen:
								if err != nil {
									failures = append(failures, fmt.Errorf("%s: %w", label, err))
								}
							case <-time.After(10 * time.Second):
								failures = append(failures, fmt.Errorf("%s: upstream tunnel did not receive client data", label))
							}
						}
					} else {
						failures = append(failures, fmt.Errorf("%s: admitted CONNECT before SIGTERM must get a 200 tunnel before D, never a refusal; got status %d Proxy-Status %q; raw bytes %s",
							label, resp.StatusCode, resp.Joined("Proxy-Status"), rawSnippet(rc.Bytes(), 1024)))
					}
					_ = conn.Close()
					_ = p.Stop()
					up.Close()
				}
			}
		}
	}

partB:
	// Part B: after SIGTERM a CONNECT that comes later is not admitted, by a
	// new connection or buffered on an existing idle client connection. An
	// open tunnel keeps the process alive up to D while this is tested.
	{
		label := "connect-after-signal"
		tunnelReady := make(chan struct{}, 1)
		tunnelData := make(chan struct{}, 1)
		up, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
			if idx != 0 {
				// An idle connection no request caused is free; record any
				// request bytes that arrive on a later connection.
				_ = c.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
				buf := make([]byte, 512)
				n, rerr := c.Read(buf)
				if n > 0 {
					s.AddErr("upstream contacted for a CONNECT after signal: %s", rawSnippet(buf[:n], 512))
					return
				}
				if rerr != nil && isRuleTimeout(rerr) {
					return
				}
				return
			}
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			br := bufio.NewReader(c)
			req, err := ReadRequest(br, true)
			if err != nil {
				s.AddErr("read first CONNECT: %v", err)
				return
			}
			if req.Method != "CONNECT" {
				s.AddErr("first upstream method %q, want CONNECT", req.Method)
				return
			}
			if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
				s.AddErr("write 200 for first tunnel: %v", err)
				return
			}
			tunnelReady <- struct{}{}
			_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
			buf := make([]byte, 128)
			for {
				n, rerr := br.Read(buf)
				if n > 0 {
					select {
					case tunnelData <- struct{}{}:
					default:
					}
					if _, werr := c.Write(buf[:n]); werr != nil {
						return
					}
				}
				if rerr != nil {
					return
				}
			}
		})
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: start upstream: %w", label, err))
		} else {
			p, err := cc.startProxy(ctx, k, up.Addr(), nil, "-drain-timeout", "8s")
			if err != nil {
				up.Close()
				failures = append(failures, fmt.Errorf("%s: start proxy: %w", label, err))
			} else {
				// Open and verify an open tunnel to keep D away during the
				// post-signal attempts.
				connA, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
				if err != nil {
					failures = append(failures, fmt.Errorf("%s: dial proxy for open tunnel: %w", label, err))
				} else {
					_ = connA.SetDeadline(time.Now().Add(4 * time.Second))
					if _, err := io.WriteString(connA, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
						failures = append(failures, fmt.Errorf("%s: write tunnel CONNECT: %w", label, err))
					} else {
						brA := bufio.NewReader(connA)
						resp, rerr := ReadResponse(brA, true)
						if rerr != nil || resp.StatusCode != 200 {
							failures = append(failures, fmt.Errorf("%s: open tunnel CONNECT: resp=%v err=%v", label, resp, rerr))
						} else {
							select {
							case <-tunnelReady:
							case <-time.After(2 * time.Second):
								failures = append(failures, fmt.Errorf("%s: upstream did not see open tunnel CONNECT", label))
							}
						}
					}
				}
				idleConn, idleErr := dialRuleProxy(ctx, p.Addr, 3*time.Second)
				if idleErr != nil {
					failures = append(failures, fmt.Errorf("%s: dial idle client connection: %w", label, idleErr))
				}
				time.Sleep(100 * time.Millisecond)
				as0, errAS := k.ASReqs()
				tgs0, errTGS := k.TGSReqs()
				if errAS != nil || errTGS != nil {
					failures = append(failures, fmt.Errorf("%s: KDC counts: AS err %v, TGS err %v", label, errAS, errTGS))
				}
				if err := p.Signal(syscall.SIGTERM); err != nil {
					failures = append(failures, fmt.Errorf("%s: signal: %w", label, err))
				}
				time.Sleep(150 * time.Millisecond)

				checkPostSignal := func(which string, conn net.Conn, dialErr error) {
					if conn == nil {
						if dialErr == nil {
							failures = append(failures, fmt.Errorf("%s/%s: no connection and no dial error", label, which))
						}
						return
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					_, werr := io.WriteString(conn, "CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n")
					if werr != nil {
						// A close before the request is read is a permitted
						// close without an answer.
						return
					}
					rc := &recordConn{Conn: conn}
					br := bufio.NewReader(rc)
					code, _, herr := readResponseHeadInfo(br)
					if herr != nil {
						if errors.Is(herr, io.EOF) || isRuleReset(herr) || isRuleTimeout(herr) && len(rc.Bytes()) == 0 {
							// A timeout after writing with no answer is only
							// acceptable if the connection was actually closed;
							// a timeout here means it stayed open.
							if isRuleTimeout(herr) {
								failures = append(failures, fmt.Errorf("%s/%s: connection stayed open with no answer or close after the post-signal CONNECT; raw bytes %s",
									label, which, rawSnippet(rc.Bytes(), 512)))
							}
							return
						}
						failures = append(failures, fmt.Errorf("%s/%s: read post-signal CONNECT response: %v; raw bytes %s",
							label, which, herr, rawSnippet(rc.Bytes(), 512)))
						return
					}
					if code != 503 {
						if code < 400 {
							failures = append(failures, fmt.Errorf("%s/%s: CONNECT after signal admitted with status %d; raw bytes %s",
								label, which, code, rawSnippet(rc.Bytes(), 512)))
						} else {
							failures = append(failures, fmt.Errorf("%s/%s: unadmitted CONNECT after signal got status %d, want only 503 or a closed connection (no other 4xx); raw bytes %s",
								label, which, code, rawSnippet(rc.Bytes(), 512)))
						}
					}
				}

				newConn, newErr := dialRuleProxy(ctx, p.Addr, 300*time.Millisecond)
				checkPostSignal("new-connection", newConn, newErr)
				checkPostSignal("idle-connection", idleConn, idleErr)

				time.Sleep(400 * time.Millisecond)
				if errAS == nil && errTGS == nil {
					if as1, err := k.ASReqs(); err == nil {
						if tgs1, terr := k.TGSReqs(); terr == nil && (as1 != as0 || tgs1 != tgs0) {
							failures = append(failures, fmt.Errorf("%s: KDC contacted for a CONNECT after signal: AS %d->%d TGS %d->%d",
								label, as0, as1, tgs0, tgs1))
						}
					}
				}
				if errs := up.Errors(); len(errs) > 0 {
					failures = append(failures, fmt.Errorf("%s: %s", label, strings.Join(errs, "; ")))
				}
				if connA != nil {
					_ = connA.Close()
				}
				_ = p.Stop()
				up.Close()
			}
		}
	}
	return errors.Join(failures...)
}

// ---------------------------------------------------------------------------
// TUNNEL-18

// TUNNEL-18 rule sentences enforced here:
//   - "Always: after an exchange the proxy keeps the upstream connection only
//     if the upstream proxy refused or challenged the last CONNECT on it, the
//     proxy has read that answer to its end, and the answer lets the
//     connection persist. The proxy closes every other connection of the
//     exchange. No byte of a tunnel is ever read as an HTTP message."
//   - "Always: when an exchange is done, the proxy does nothing more for it."
func runRuleTunnel18(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	const bData = "TUNNEL-BANNER"
	const clientData = "CLIENT-TUNNEL-DATA"
	const bReq = "http://example.com/b"
	const cReq = "http://example.com/c"

	var mu sync.Mutex
	var conn1Tail []byte
	var targets []string
	conn1Closed := make(chan struct{})
	var conn1Once sync.Once
	srv, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx == 0 {
			defer conn1Once.Do(func() { close(conn1Closed) })
			_ = c.SetDeadline(time.Now().Add(12 * time.Second))
			br := bufio.NewReader(c)
			req, err := ReadRequest(br, true)
			if err != nil {
				s.AddErr("read CONNECT: %v", err)
				return
			}
			if req.Method != "CONNECT" || !ptSameTarget(req.Target, "example.com:443") {
				s.AddErr("first upstream request %s %s, want CONNECT example.com:443", req.Method, req.Target)
				return
			}
			if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"+bData); err != nil {
				s.AddErr("write 200 CL0 and banner: %v", err)
				return
			}
			_ = c.SetReadDeadline(time.Time{})
			buf := make([]byte, 4096)
			for {
				n, rerr := br.Read(buf)
				if n > 0 {
					mu.Lock()
					conn1Tail = append(conn1Tail, buf[:n]...)
					mu.Unlock()
				}
				if rerr != nil {
					return
				}
			}
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(c)
		for {
			req, err := ReadRequest(br, false)
			if err != nil {
				return
			}
			mu.Lock()
			targets = append(targets, req.Target)
			mu.Unlock()
			body := "NOPE"
			switch req.Target {
			case bReq:
				body = "B-OK"
			case cReq:
				body = "C-OK"
			}
			if _, err := io.WriteString(c, fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)); err != nil {
				return
			}
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-idle-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()

	connA, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer connA.Close()
	_ = connA.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(connA, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	brA := bufio.NewReader(connA)
	respA, err := ReadResponse(brA, true)
	if err != nil || respA.StatusCode != 200 {
		return fmt.Errorf("CONNECT response: resp=%v err=%w", respA, err)
	}
	banner := make([]byte, len(bData))
	if _, err := io.ReadFull(brA, banner); err != nil {
		return fmt.Errorf("read tunnel banner: %w", err)
	}
	if string(banner) != bData {
		return fmt.Errorf("tunnel banner %q, want %q", string(banner), bData)
	}
	if _, err := io.WriteString(connA, clientData); err != nil {
		return fmt.Errorf("write tunnel data: %w", err)
	}
	// Let the tunnel data reach the upstream connection before another
	// client asks for a response.
	waitDeadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		tail := string(conn1Tail)
		mu.Unlock()
		if tail == clientData {
			break
		}
		if time.Now().After(waitDeadline) {
			return fmt.Errorf("upstream first connection did not receive the tunnel data %q; got %q",
				clientData, tail)
		}
		time.Sleep(5 * time.Millisecond)
	}

	getClient := func(path, wantBody string) error {
		conn, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		host := "example.com"
		if _, err := fmt.Fprintf(conn, "GET http://%s%s HTTP/1.1\r\nHost: %s\r\n\r\n", host, path, host); err != nil {
			return err
		}
		resp, rerr := ReadResponse(bufio.NewReader(conn), false)
		if rerr != nil {
			mu.Lock()
			tail := string(conn1Tail)
			mu.Unlock()
			return fmt.Errorf("GET %s response: %w; first upstream connection tail %q", path, rerr, tail)
		}
		if resp.StatusCode != 200 || string(resp.Body) != wantBody {
			return fmt.Errorf("GET %s: want 200 %q, got %d %q", path, wantBody, resp.StatusCode, string(resp.Body))
		}
		mu.Lock()
		tail := string(conn1Tail)
		mu.Unlock()
		if tail != clientData {
			return fmt.Errorf("after GET %s, first upstream connection carried %q, want only tunnel data %q (no HTTP request)",
				path, tail, clientData)
		}
		return nil
	}
	if err := getClient("/b", "B-OK"); err != nil {
		return err
	}
	// Finish the tunnel; its upstream connection must not be kept or reused.
	_ = connA.Close()
	select {
	case <-conn1Closed:
	case <-time.After(3 * time.Second):
		mu.Lock()
		tail := string(conn1Tail)
		mu.Unlock()
		return fmt.Errorf("upstream connection of the CONNECT tunnel stayed open 3s after the tunnel ended; tail %q", tail)
	}
	if err := getClient("/c", "C-OK"); err != nil {
		return err
	}
	mu.Lock()
	tail := string(conn1Tail)
	gotTargets := append([]string(nil), targets...)
	mu.Unlock()
	if tail != clientData {
		return fmt.Errorf("first upstream connection carried %q, want tunnel data %q only", tail, clientData)
	}
	wantB, wantC := false, false
	for _, t := range gotTargets {
		if t == bReq {
			wantB = true
		}
		if t == cReq {
			wantC = true
		}
	}
	if !wantB || !wantC {
		return fmt.Errorf("upstream served targets %v, want both %s and %s", gotTargets, bReq, cReq)
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("upstream script: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ---------------------------------------------------------------------------
// TUNNEL-14

// TUNNEL-14 TLS 1.2 sentences enforced here:
//   - "With TLS 1.2 to the upstream proxy, two things differ. The client's
//     end is never passed on. When the proxy reads the upstream's end, in the
//     same step it replies, unless it has already ended its sending there,
//     closes the upstream connection, and discards what it holds for it..."
//   - "The tunnel stays open until the upstream's end is passed on to the
//     client. At that moment the final drain of the client connection starts."
//
// The existing FEAT-TUNNEL-2/FEAT-TLS-3 case is left untouched; this is the
// new form written from lab/spec/DIFFERENCES.md.
func runRuleTunnel14TLS12(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newTLSFixtures()
	if err != nil {
		return err
	}
	const clientData = "TLS-CLIENT-DATA"
	const reply = "TLS-REVERSE-REPLY"
	resultCh := make(chan error, 1)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer rawLn.Close()
	go func() {
		rawConn, err := rawLn.Accept()
		if err != nil {
			resultCh <- fmt.Errorf("accept: %w", err)
			return
		}
		rc := &recordConn{Conn: rawConn}
		defer rawConn.Close()
		cfg := &tls.Config{Certificates: []tls.Certificate{fx.goodCert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
		c := tls.Server(rc, cfg)
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(c)
		req, err := ReadRequest(br, true)
		if err != nil {
			resultCh <- fmt.Errorf("read CONNECT: %w (raw from proxy %s)", err, rawSnippet(rc.Bytes(), 256))
			return
		}
		if req.Method != "CONNECT" {
			resultCh <- fmt.Errorf("upstream method %q, want CONNECT", req.Method)
			return
		}
		if v := c.ConnectionState().Version; v != tls.VersionTLS12 {
			resultCh <- fmt.Errorf("upstream TLS version %#x, want TLS 1.2", v)
			return
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			resultCh <- fmt.Errorf("write 200: %w", err)
			return
		}
		buf := make([]byte, len(clientData))
		if _, err := io.ReadFull(br, buf); err != nil {
			resultCh <- fmt.Errorf("read client tunnel data: %w", err)
			return
		}
		if string(buf) != clientData {
			resultCh <- fmt.Errorf("client tunnel data %q, want %q", string(buf), clientData)
			return
		}
		// After the client's half-close, the proxy must not pass that end to
		// the TLS 1.2 upstream: no close_notify and no TCP FIN/alert.
		_ = c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		one := make([]byte, 1)
		n, rerr := c.Read(one)
		if n > 0 || (rerr != nil && !isRuleTimeout(rerr)) {
			types, _ := parseTLSRecordTypes(rc.Bytes())
			resultCh <- fmt.Errorf("proxy passed the client's end to the TLS 1.2 upstream before the upstream ended: n=%d err=%v record types %v last bytes hex %s",
				n, rerr, types, rawTailHex(rc.Bytes(), 64))
			return
		}
		if rerr == nil {
			types, _ := parseTLSRecordTypes(rc.Bytes())
			resultCh <- fmt.Errorf("proxy sent unexpected byte to the TLS 1.2 upstream before upstream answered: record types %v last bytes hex %s",
				types, rawTailHex(rc.Bytes(), 64))
			return
		}
		if types, perr := parseTLSRecordTypes(rc.Bytes()); perr == nil {
			for _, typ := range types {
				if typ == 21 {
					resultCh <- fmt.Errorf("proxy sent a TLS alert (close_notify) before the upstream ended; record types %v last bytes hex %s",
						types, rawTailHex(rc.Bytes(), 64))
					return
				}
			}
		}
		_ = c.SetReadDeadline(time.Time{})
		if _, err := io.WriteString(c, reply); err != nil {
			resultCh <- fmt.Errorf("write answer: %w", err)
			return
		}
		if err := c.CloseWrite(); err != nil {
			resultCh <- fmt.Errorf("send upstream close_notify: %w", err)
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		extra, rerr := io.ReadAll(c)
		if len(extra) > 0 {
			resultCh <- fmt.Errorf("proxy sent tunnel bytes after the upstream's close_notify: %s", rawSnippet(extra, 256))
			return
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) && !isRuleReset(rerr) {
			resultCh <- fmt.Errorf("read proxy reply close_notify: %w", rerr)
			return
		}
		if err := checkCloseNotifyRecords(rc.Bytes()); err != nil {
			types, _ := parseTLSRecordTypes(rc.Bytes())
			resultCh <- fmt.Errorf("proxy did not reply with close_notify after the upstream's own: %v record types %v last bytes hex %s",
				err, types, rawTailHex(rc.Bytes(), 64))
			return
		}
		// The upstream connection must be closed as well.
		_ = rawConn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
		var tail [1]byte
		_, terr := rawConn.Read(tail[:])
		if terr == nil || isRuleTimeout(terr) {
			resultCh <- fmt.Errorf("proxy kept the upstream TLS connection open after replying: %v", terr)
			return
		}
		resultCh <- nil
	}()

	p, err := cc.startProxy(ctx, k, rawLn.Addr().String(), nil, "-upstream-tls", "-upstream-ca", fx.caFile, "-connect-ports", "443")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, true)
	if err != nil || resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT response: resp=%v err=%w", resp, err)
	}
	if _, err := io.WriteString(conn, clientData); err != nil {
		return fmt.Errorf("write client tunnel data: %w", err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			return fmt.Errorf("client half-close: %w", err)
		}
	} else {
		return errors.New("client connection cannot CloseWrite")
	}
	got, rerr := io.ReadAll(br)
	var serverErr error
	select {
	case serverErr = <-resultCh:
	case <-time.After(3 * time.Second):
		serverErr = errors.New("upstream script did not finish")
	}
	if rerr != nil {
		if serverErr != nil {
			return fmt.Errorf("TUNNEL-14 TLS 1.2: client read answer after half-close: %w (got %s); upstream: %w", rerr, rawSnippet(got, 256), serverErr)
		}
		return fmt.Errorf("TUNNEL-14 TLS 1.2: client read answer after half-close: %w (got %s)", rerr, rawSnippet(got, 256))
	}
	if string(got) != reply {
		if serverErr != nil {
			return fmt.Errorf("TUNNEL-14 TLS 1.2: client got %s after half-close, want answer %q; upstream: %w", rawSnippet(got, 256), reply, serverErr)
		}
		return fmt.Errorf("TUNNEL-14 TLS 1.2: client got %s after half-close, want answer %q", rawSnippet(got, 256), reply)
	}
	if serverErr != nil {
		return fmt.Errorf("TUNNEL-14 TLS 1.2: %w", serverErr)
	}
	return nil
}

func init() {
	registerCoded(CodedCase{
		ID: "rule-tunnel-2-content-declared", Catalogue: "FEAT-RULE-1", Parallel: true,
		Catches: "admits a CONNECT with Transfer-Encoding, Content-Length 5 or two Content-Length lines, or refuses Content-Length 0; contacts far side/KDC for a refused CONNECT",
		Run:     runRuleTunnel2,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-5-unusable-connect-answer", Catalogue: "FEAT-RULE-2", Parallel: true,
		Catches: "treats garbage, 101, HTTP/1.0 with TE, or conflicting Content-Length (403 or 103) as a valid CONNECT answer, or misnames the 502 Proxy-Status error",
		Run:     runRuleTunnel5,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-6-connect-answer-cause", Catalogue: "FEAT-RULE-3", Parallel: true,
		Catches: "does not refuse with 502 connection_terminated when upstream closes inside a header or resets before answering, or answers more than one final",
		Run:     runRuleTunnel6,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-8-refusal-last", Catalogue: "FEAT-RULE-4", Parallel: true,
		Catches: "answers/forwards a pipelined request after a passed-on refusal, or ends the client connection with RST/before the whole refusal instead of FIN after it",
		Run:     runRuleTunnel8,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-9-refusal-cut", Catalogue: "FEAT-RULE-5", Parallel: true,
		Catches: "makes a cut or stalled refusal look complete, sends FIN instead of reset for a body with neither length nor chunks, or fails to give up on cut/R timeout",
		Run:     runRuleTunnel9,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-15-abort", Catalogue: "FEAT-RULE-6", Parallel: true,
		Catches: "waits for timeout after a client reset or leaves the upstream open, or fails to deliver provably received bytes and end the other connection after an open-tunnel abort",
		Run:     runRuleTunnel15,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-17-stop-connect", Catalogue: "FEAT-RULE-7", Parallel: true,
		Catches: "answers a waiting CONNECT after SIGTERM with something other than tunnel or 503, names the far side in 503, or admits/contacts a CONNECT sent after the signal",
		Run:     runRuleTunnel17,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-18-no-reuse", Catalogue: "FEAT-RULE-8", Parallel: true,
		Catches: "returns the upstream connection of a 200 CONNECT with Content-Length 0 to the pool and sends another request into the tunnel, or keeps it after the tunnel ends",
		Run:     runRuleTunnel18,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-14-tls12-client-end", Catalogue: "FEAT-RULE-9", Parallel: true,
		Catches: "passes the client's half-close as close_notify to a TLS 1.2 upstream before the upstream ends, loses the answer, fails to reply close_notify/close upstream, or closes the client too early",
		Run:     runRuleTunnel14TLS12,
	})
}
