package contract

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ConnScript is a sequence of raw TCP steps run for one accepted connection.
type ConnScript struct {
	Steps []UpstreamStep `json:"steps"`
}

// UpstreamStep is one scripted upstream/origin action.
type UpstreamStep struct {
	Op       string         `json:"op"`
	Text     string         `json:"text,omitempty"`
	Base64   string         `json:"base64,omitempty"`
	WaitMS   int            `json:"wait_ms,omitempty"`
	N        int            `json:"n,omitempty"`
	Until    string         `json:"until,omitempty"`
	Expect   *RequestExpect `json:"expect,omitempty"`
	Bytes    *string        `json:"bytes,omitempty"`
	BytesB64 *string        `json:"bytes_base64,omitempty"`
}

type RequestExpect struct {
	FreshToken  bool           `json:"fresh_token,omitempty"` // check the authenticator against earlier marked requests
	Method      string         `json:"method,omitempty"`
	Target      string         `json:"target,omitempty"`
	TargetOneOf []string       `json:"target_one_of,omitempty"`
	Proto       string         `json:"proto,omitempty"`
	Headers     []HeaderExpect `json:"headers,omitempty"`
	Body        *string        `json:"body,omitempty"`
	BodyBase64  *string        `json:"body_base64,omitempty"`
	Trailers    []HeaderExpect `json:"trailers,omitempty"`
}

type HeaderExpect struct {
	Name   string `json:"name"`
	Absent bool   `json:"absent,omitempty"`
	// Optional accepts a missing field. A field that is there is still checked.
	Optional      bool     `json:"optional,omitempty"`
	Present       *bool    `json:"present,omitempty"`
	Value         *string  `json:"value,omitempty"`
	ValueContains string   `json:"value_contains,omitempty"`
	ValuePrefix   string   `json:"value_prefix,omitempty"`
	ValueSuffix   string   `json:"value_suffix,omitempty"`
	ValueRegex    string   `json:"value_regex,omitempty"`
	Values        []string `json:"values,omitempty"`
	Count         *int     `json:"count,omitempty"`
	// ReceivedNow wants the time at which the proxy received the message.
	ReceivedNow bool `json:"received_now,omitempty"`
}

// Vars are runtime placeholders substituted into case bytes and assertions.
type Vars struct {
	Pseudonym    string
	UpstreamPort string
	TargetPort   string
	ProxyAddr    string
	SentAt       time.Time // when the client sent its last bytes
}

func (v Vars) expand(s string) string {
	r := strings.NewReplacer(
		"{{pseudonym}}", v.Pseudonym,
		"{{upstream_port}}", v.UpstreamPort,
		"{{target_port}}", v.TargetPort,
		"{{proxy_addr}}", v.ProxyAddr,
	)
	out := r.Replace(s)
	if i := strings.LastIndex(v.ProxyAddr, ":"); i >= 0 {
		out = strings.ReplaceAll(out, "{{proxy_port}}", v.ProxyAddr[i+1:])
	}
	return out
}

// matchExpected compares an actual string with an expected template. The
// {{token}} placeholder matches any non-empty base64 SPNEGO token.
func matchExpected(vars Vars, expected, actual string) bool {
	exp := vars.expand(expected)
	if strings.Contains(exp, "{{token}}") {
		parts := strings.Split(exp, "{{token}}")
		var b strings.Builder
		b.WriteString("^")
		for i, p := range parts {
			if i > 0 {
				b.WriteString(`[A-Za-z0-9+/=]+`)
			}
			b.WriteString(regexp.QuoteMeta(p))
		}
		b.WriteString("$")
		re, err := regexp.Compile(b.String())
		return err == nil && re.MatchString(actual)
	}
	return exp == actual
}

func (h HeaderExpect) check(fields []HeaderField, vars Vars) error {
	var got []string
	for _, f := range fields {
		if strings.EqualFold(f.Name, h.Name) {
			got = append(got, f.Value)
		}
	}
	joined := strings.Join(got, ", ")
	if h.Absent {
		if len(got) > 0 {
			return fmt.Errorf("header %s: want absent, got %q", h.Name, got)
		}
		return nil
	}
	if h.Optional && len(got) == 0 {
		return nil
	}
	if h.Present != nil {
		if *h.Present && len(got) == 0 {
			return fmt.Errorf("header %s: want present, got absent", h.Name)
		}
		if !*h.Present && len(got) > 0 {
			return fmt.Errorf("header %s: want absent, got %q", h.Name, got)
		}
	}
	if h.Count != nil && len(got) != *h.Count {
		return fmt.Errorf("header %s: want %d field line(s), got %d (%q)", h.Name, *h.Count, len(got), got)
	}
	if len(got) == 0 && (h.Value != nil || h.ValueContains != "" || h.ValuePrefix != "" || h.ValueSuffix != "" || h.ValueRegex != "" || len(h.Values) > 0) {
		return fmt.Errorf("header %s: want present, got absent", h.Name)
	}
	if h.Value != nil && !matchExpected(vars, *h.Value, joined) {
		return fmt.Errorf("header %s: want value %q, got %q", h.Name, vars.expand(*h.Value), joined)
	}
	if h.ValueContains != "" {
		want := vars.expand(h.ValueContains)
		if !strings.Contains(joined, want) {
			return fmt.Errorf("header %s: want value containing %q, got %q", h.Name, want, joined)
		}
	}
	if h.ValuePrefix != "" {
		want := vars.expand(h.ValuePrefix)
		if !strings.HasPrefix(joined, want) {
			return fmt.Errorf("header %s: want value prefix %q, got %q", h.Name, want, joined)
		}
	}
	if h.ValueSuffix != "" {
		want := vars.expand(h.ValueSuffix)
		if !strings.HasSuffix(joined, want) {
			return fmt.Errorf("header %s: want value suffix %q, got %q", h.Name, want, joined)
		}
	}
	if h.ValueRegex != "" {
		ok, err := regexp.MatchString(h.ValueRegex, joined)
		if err != nil {
			return fmt.Errorf("header %s: bad regex %q: %w", h.Name, h.ValueRegex, err)
		}
		if !ok {
			return fmt.Errorf("header %s: want regex %q, got %q", h.Name, h.ValueRegex, joined)
		}
	}
	if h.ReceivedNow {
		if err := checkReceivedNow(joined, vars.SentAt, time.Now()); err != nil {
			return fmt.Errorf("header %s: %w", h.Name, err)
		}
	}
	if len(h.Values) > 0 {
		if len(got) != len(h.Values) {
			return fmt.Errorf("header %s: want ordered field-line values %q, got %q", h.Name, h.Values, got)
		}
		for i := range h.Values {
			if !matchExpected(vars, h.Values[i], got[i]) {
				return fmt.Errorf("header %s field line %d: want %q, got %q (all: %q)", h.Name, i+1, vars.expand(h.Values[i]), got[i], got)
			}
		}
	}
	if h.Present == nil && !h.Absent && h.Value == nil && h.ValueContains == "" && h.ValuePrefix == "" && h.ValueSuffix == "" && h.ValueRegex == "" && len(h.Values) == 0 && h.Count == nil && len(got) == 0 {
		return fmt.Errorf("header %s: want present, got absent", h.Name)
	}
	return nil
}

// checkReceivedNow wants an IMF-fixdate between the two times. The date has
// whole seconds, so it may be up to one second early.
func checkReceivedNow(value string, from, to time.Time) error {
	date, err := http.ParseTime(value)
	if err != nil || date.Format(http.TimeFormat) != value {
		return fmt.Errorf("want an IMF-fixdate, got %q", value)
	}
	if date.Before(from.Add(-time.Second)) || date.After(to.Add(time.Second)) {
		return fmt.Errorf("want a time from %s to %s, got %q", from.UTC().Format(time.TimeOnly), to.UTC().Format(time.TimeOnly), value)
	}
	return nil
}

func checkHeaders(fields []HeaderField, expects []HeaderExpect, vars Vars, what string) error {
	for _, h := range expects {
		if err := h.check(fields, vars); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
	}
	return nil
}

func checkBody(want *string, wantB64 *string, got []byte, vars Vars) error {
	if want != nil {
		exp := vars.expand(*want)
		if string(got) != exp {
			return fmt.Errorf("body: want %q (%d bytes), got %q (%d bytes)", exp, len(exp), string(got), len(got))
		}
	}
	if wantB64 != nil {
		exp, err := base64.StdEncoding.DecodeString(*wantB64)
		if err != nil {
			return fmt.Errorf("case body_base64 invalid: %w", err)
		}
		if !bytes.Equal(got, exp) {
			return fmt.Errorf("body: want base64 %q, got %q", *wantB64, string(got))
		}
	}
	return nil
}

func checkRequest(m *Message, exp *RequestExpect, vars Vars) error {
	if exp == nil {
		return nil
	}
	if exp.Method != "" && m.Method != vars.expand(exp.Method) {
		return fmt.Errorf("request method: want %q, got %q (line %q)", vars.expand(exp.Method), m.Method, m.RequestLine)
	}
	matchesTarget := func(want string) bool {
		if m.Method == "CONNECT" {
			return ptSameTarget(m.Target, want)
		}
		return m.Target == want
	}
	if exp.Target != "" && !matchesTarget(vars.expand(exp.Target)) {
		return fmt.Errorf("request target: want %q, got %q (line %q)", vars.expand(exp.Target), m.Target, m.RequestLine)
	}
	if len(exp.TargetOneOf) > 0 {
		ok := false
		var wants []string
		for _, cand := range exp.TargetOneOf {
			cand = vars.expand(cand)
			wants = append(wants, cand)
			if matchesTarget(cand) {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("request target: want one of %q, got %q (line %q)", wants, m.Target, m.RequestLine)
		}
	}
	if exp.Proto != "" && m.Proto != vars.expand(exp.Proto) {
		return fmt.Errorf("request protocol: want %q, got %q", vars.expand(exp.Proto), m.Proto)
	}
	if err := checkHeaders(m.Fields, exp.Headers, vars, "request headers"); err != nil {
		return err
	}
	if err := checkBody(exp.Body, exp.BodyBase64, m.Body, vars); err != nil {
		return err
	}
	if len(exp.Trailers) > 0 {
		if err := checkHeaders(m.Trailers, exp.Trailers, vars, "request trailers"); err != nil {
			return err
		}
	}
	return nil
}

// ScriptedServer is a raw TCP listener that runs one ConnScript per accepted
// connection. It is entirely local to the contract runner.
type ScriptedServer struct {
	name    string
	ln      net.Listener
	scripts []ConnScript
	addr    string
	varsMu  sync.RWMutex
	vars    Vars

	mu        sync.Mutex
	accepted  int
	tokens    []string // marked requests, checked once all scripts finish
	errs      []string
	conns     map[net.Conn]struct{}
	wg        sync.WaitGroup
	acceptWg  sync.WaitGroup
	closed    chan struct{}
	closeOnce sync.Once
	timeout   time.Duration
}

// setupMu serialises port allocation and binding across parallel cases so a
// freed temporary port from one case cannot be grabbed by another case's
// listener before the first case's proxy binds it.
var setupMu sync.Mutex

func StartScripted(name string, scripts []ConnScript, vars Vars) (*ScriptedServer, error) {
	setupMu.Lock()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	setupMu.Unlock()
	if err != nil {
		return nil, err
	}
	s := &ScriptedServer{
		name:    name,
		ln:      ln,
		scripts: scripts,
		addr:    ln.Addr().String(),
		vars:    vars,
		conns:   make(map[net.Conn]struct{}),
		closed:  make(chan struct{}),
		timeout: 8 * time.Second,
	}
	s.acceptWg.Go(s.acceptLoop)
	return s, nil
}

func (s *ScriptedServer) Addr() string { return s.addr }

func (s *ScriptedServer) SetVars(v Vars) {
	s.varsMu.Lock()
	s.vars = v
	s.varsMu.Unlock()
}

func (s *ScriptedServer) getVars() Vars {
	s.varsMu.RLock()
	defer s.varsMu.RUnlock()
	return s.vars
}

func (s *ScriptedServer) Port() string {
	_, p, _ := net.SplitHostPort(s.addr)
	return p
}

func (s *ScriptedServer) addErr(format string, args ...any) {
	s.mu.Lock()
	s.errs = append(s.errs, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

func (s *ScriptedServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				s.addErr("accept error: %v", err)
				return
			}
		}
		s.mu.Lock()
		idx := s.accepted
		s.accepted++
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		if idx >= len(s.scripts) {
			s.addErr("unexpected %s connection #%d (no script; expected %d)", s.name, idx+1, len(s.scripts))
			_ = conn.Close()
			s.mu.Lock()
			delete(s.conns, conn)
			s.mu.Unlock()
			continue
		}
		script := s.scripts[idx]
		s.wg.Go(func() { s.runConn(conn, idx, script) })
	}
}

func (s *ScriptedServer) runConn(conn net.Conn, idx int, script ConnScript) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()
	br := bufio.NewReader(conn)
	for stepIdx, st := range script.Steps {
		if err := s.runStep(conn, br, st); err != nil {
			// A proxy may reset a 407 connection with the body unread. If
			// the reset won the race, still check for buffered extra bytes.
			if st.Op == "half_close" && errors.Is(err, syscall.ENOTCONN) &&
				stepIdx+1 < len(script.Steps) && script.Steps[stepIdx+1].Op == "expect_closed" {
				continue
			}
			s.addErr("%s connection #%d step %d (%s): %v", s.name, idx+1, stepIdx+1, st.Op, err)
			return
		}
	}
}

func (s *ScriptedServer) deadline(conn net.Conn, d time.Duration) {
	_ = conn.SetDeadline(time.Now().Add(d))
}

func (s *ScriptedServer) runStep(conn net.Conn, br *bufio.Reader, st UpstreamStep) error {
	vars := s.getVars()
	switch st.Op {
	case "read_request", "read_request_head":
		s.deadline(conn, s.timeout)
		m, err := ReadRequest(br, st.Op == "read_request_head")
		if err != nil {
			return fmt.Errorf("read request: %w", err)
		}
		if err := checkRequest(m, st.Expect, vars); err != nil {
			return err
		}
		if st.Expect != nil && st.Expect.FreshToken {
			s.mu.Lock()
			s.tokens = append(s.tokens, m.Joined("Proxy-Authorization"))
			s.mu.Unlock()
		}
	case "read_exact":
		if st.N <= 0 {
			return fmt.Errorf("read_exact needs n > 0")
		}
		s.deadline(conn, s.timeout)
		buf := make([]byte, st.N)
		if _, err := readFullBuf(br, buf); err != nil {
			return fmt.Errorf("read_exact %d: %w (got %q)", st.N, err, string(buf))
		}
		if err := checkRawBytes(st.Bytes, st.BytesB64, buf, vars); err != nil {
			return err
		}
	case "read_chunked_body":
		s.deadline(conn, s.timeout)
		body, trailers, err := parseChunked(br)
		if err != nil {
			return fmt.Errorf("read_chunked_body: %w (got %q)", err, string(body))
		}
		if st.Expect != nil {
			if err := checkBody(st.Expect.Body, st.Expect.BodyBase64, body, vars); err != nil {
				return err
			}
			if len(st.Expect.Trailers) > 0 {
				if err := checkHeaders(trailers, st.Expect.Trailers, vars, "request trailers"); err != nil {
					return err
				}
			}
		}
	case "read_until":
		if st.Until == "" {
			return fmt.Errorf("read_until needs until")
		}
		s.deadline(conn, s.timeout)
		data, err := readUntil(br, []byte(vars.expand(st.Until)), 0, false, s.timeout)
		if err != nil {
			return fmt.Errorf("read_until %q: %w (got %q)", st.Until, err, string(data))
		}
		if err := checkRawBytes(st.Bytes, st.BytesB64, data, vars); err != nil {
			return err
		}
	case "read_eof":
		s.deadline(conn, s.timeout)
		data, err := readAllUntilEOF(conn, br, s.timeout)
		if err != nil {
			return fmt.Errorf("read_eof: %w (got %q)", err, string(data))
		}
		if err := checkRawBytes(st.Bytes, st.BytesB64, data, vars); err != nil {
			return err
		}
	case "send":
		data, err := stepBytes(st.Text, st.Base64, vars)
		if err != nil {
			return err
		}
		s.deadline(conn, s.timeout)
		if _, err := conn.Write(data); err != nil {
			return fmt.Errorf("send: %w", err)
		}
	case "wait":
		d := time.Duration(st.WaitMS) * time.Millisecond
		if d <= 0 {
			d = 100 * time.Millisecond
		}
		time.Sleep(d)
	case "half_close":
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			return cw.CloseWrite()
		}
		return nil
	case "close":
		return conn.Close()
	case "expect_no_data":
		d := time.Duration(st.WaitMS) * time.Millisecond
		if d <= 0 {
			d = 150 * time.Millisecond
		}
		_ = conn.SetReadDeadline(time.Now().Add(d))
		buf := make([]byte, 256)
		n, err := br.Read(buf)
		if n > 0 {
			return fmt.Errorf("unexpected %d byte(s): %q", n, string(buf[:n]))
		}
		if err == nil {
			return fmt.Errorf("unexpected EOF/read result")
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			_ = conn.SetReadDeadline(time.Time{})
			return nil
		}
		return fmt.Errorf("connection ended while expecting no data: %w", err)
	case "expect_closed":
		s.deadline(conn, s.timeout)
		buf := make([]byte, 256)
		n, err := br.Read(buf)
		if n > 0 {
			return fmt.Errorf("expected closed connection, got %d byte(s)", n)
		}
		if err == nil {
			return fmt.Errorf("read returned no data and no error")
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return fmt.Errorf("connection stayed open")
		}
		return nil
	default:
		return fmt.Errorf("unknown upstream step op %q", st.Op)
	}
	return nil
}

func readFullBuf(br *bufio.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := br.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func checkRawBytes(want *string, wantB64 *string, got []byte, vars Vars) error {
	if want != nil {
		exp := vars.expand(*want)
		if string(got) != exp {
			return fmt.Errorf("bytes: want %q (%d bytes), got %q (%d bytes)", exp, len(exp), string(got), len(got))
		}
	}
	if wantB64 != nil {
		exp, err := base64.StdEncoding.DecodeString(*wantB64)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, exp) {
			return fmt.Errorf("bytes: want base64 %q, got %q", *wantB64, string(got))
		}
	}
	return nil
}

func stepBytes(text, b64 string, vars Vars) ([]byte, error) {
	if b64 != "" {
		return base64.StdEncoding.DecodeString(b64)
	}
	return []byte(vars.expand(text)), nil
}

// Finish closes the listener, waits up to grace for every expected script to
// finish, and returns all script/connection errors.
func (s *ScriptedServer) Finish(grace time.Duration) []string {
	s.awaitAccepts(time.Second)
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.ln.Close()
	})
	s.acceptWg.Wait()
	if grace <= 0 {
		grace = 3 * time.Second
	}
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(grace):
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		s.addErr("%s: script(s) did not finish within %s", s.name, grace)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accepted < len(s.scripts) {
		s.errs = append(s.errs, fmt.Sprintf("%s: expected %d connection(s), got %d", s.name, len(s.scripts), s.accepted))
	}
	return append([]string(nil), s.errs...)
}

// awaitAccepts waits for the connections that the scripts expect. The kernel can
// have completed one that Accept has not returned yet, because the proxy need
// not wait for its peer; closing the listener now would lose it.
func (s *ScriptedServer) awaitAccepts(limit time.Duration) {
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		s.mu.Lock()
		missing := s.accepted < len(s.scripts)
		s.mu.Unlock()
		select {
		case <-s.closed:
			return
		default:
		}
		if !missing {
			return
		}
	}
}

// Close is idempotent cleanup for early failures.
func (s *ScriptedServer) Close() {
	_ = s.Finish(time.Second)
}
