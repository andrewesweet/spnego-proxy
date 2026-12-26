package contract

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

var guardianFileCounts = map[string]int{
	"acceptable.yaml":              9,
	"ambiguous.yaml":               40,
	"bad-header-characters.yaml":   15,
	"edge-cases.yaml":              8,
	"more-compliant-tests.yaml":    10,
	"real-life-test-cases.yaml":    24,
	"rfc-compliant.yaml":           14,
	"severe.yaml":                  27,
	"single-case.yaml":             1,
	"uri-specific-test-cases.yaml": 14,
}

func loadGuardianVectors() ([]guardianCase, error) {
	dir, err := ContractDir()
	if err != nil {
		return nil, err
	}
	testsDir := filepath.Join(dir, "vectors", "http-desync-guardian", "tests")
	entries, err := os.ReadDir(testsDir)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var all []guardianCase
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".yaml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(testsDir, ent.Name()))
		if err != nil {
			return nil, err
		}
		rows, err := parseGuardianYAML(data, ent.Name())
		if err != nil {
			return nil, err
		}
		if want, ok := guardianFileCounts[ent.Name()]; ok && len(rows) != want {
			return nil, fmt.Errorf("%s: parsed %d rows, want %d", ent.Name(), len(rows), want)
		}
		seen[ent.Name()] = true
		all = append(all, rows...)
	}
	for name := range guardianFileCounts {
		if !seen[name] {
			return nil, fmt.Errorf("missing guardian vector file %s", name)
		}
	}
	return all, nil
}

func guardianLooksTE(name string) bool {
	l := strings.ToLower(name)
	return strings.Contains(l, "transfer") || strings.Contains(l, "encoding")
}

func guardianLooksCL(name string) bool {
	l := strings.ToLower(name)
	return strings.Contains(l, "content") || strings.Contains(l, "length")
}

func guardianCatalogueID(c guardianCase) string {
	te, cl := false, false
	for _, h := range c.Headers {
		if guardianLooksTE(h.Name) {
			te = true
		}
		if guardianLooksCL(h.Name) {
			cl = true
		}
	}
	switch {
	case te && cl:
		return "STD-E1"
	case te:
		return "STD-E4"
	case cl:
		return "STD-E5"
	default:
		return "STD-E6"
	}
}

func guardianBodyLength(vals []string) (int, bool) {
	var chosen int64 = -1
	for _, v := range vals {
		trim := strings.TrimSpace(v)
		parts := strings.Split(trim, ",")
		allNumeric := true
		var lineVal int64 = -1
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				allNumeric = false
				break
			}
			n, err := strconv.ParseInt(p, 10, 64)
			if err != nil || n < 0 {
				allNumeric = false
				break
			}
			if lineVal < 0 {
				lineVal = n
			}
		}
		if allNumeric && lineVal >= 0 && chosen < 0 {
			chosen = lineVal
		}
	}
	if chosen < 0 || chosen > 5_000_000 {
		return 0, false
	}
	return int(chosen), true
}

func buildGuardianRaw(c guardianCase) []byte {
	target := "http://example.com" + c.URI
	var b strings.Builder
	if c.Version == "" {
		b.WriteString(c.Method + " " + target + "\r\n")
	} else {
		b.WriteString(c.Method + " " + target + " " + c.Version + "\r\n")
	}
	for _, h := range c.Headers {
		b.WriteString(h.Name + ":" + h.Value + "\r\n")
	}
	b.WriteString("\r\n")
	hasTE, hasChunked, hasCL := false, false, false
	var clVals []string
	for _, h := range c.Headers {
		name := strings.ToLower(h.Name)
		if name == "transfer-encoding" {
			hasTE = true
			if strings.Contains(strings.ToLower(h.Value), "chunked") {
				hasChunked = true
			}
		}
		if name == "content-length" {
			hasCL = true
			clVals = append(clVals, h.Value)
		}
	}
	switch {
	case hasTE && hasChunked:
		b.WriteString("4\r\nPING\r\n0\r\n\r\n")
	case hasCL:
		if n, ok := guardianBodyLength(clVals); ok && n > 0 {
			b.WriteString(strings.Repeat("P", n))
		}
	case hasTE:
		b.WriteString("PING")
	}
	return []byte(b.String())
}

type vectorUpstreamResult struct {
	raw      []byte
	complete bool
	err      error
}

type vectorUpstream struct {
	ln   net.Listener
	addr string
	wg   sync.WaitGroup
	once sync.Once
	mu   sync.Mutex
	cur  chan vectorUpstreamResult
}

func startVectorUpstream() (*vectorUpstream, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	u := &vectorUpstream{ln: ln, addr: ln.Addr().String()}
	u.wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u.wg.Go(func() { u.handle(c) })
		}
	})
	return u, nil
}

func (u *vectorUpstream) setRow() chan vectorUpstreamResult {
	ch := make(chan vectorUpstreamResult, 1)
	u.mu.Lock()
	u.cur = ch
	u.mu.Unlock()
	return ch
}

func (u *vectorUpstream) Close() {
	u.once.Do(func() { _ = u.ln.Close() })
	done := make(chan struct{})
	go func() { u.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

func readForwardedCapture(conn net.Conn) vectorUpstreamResult {
	var raw []byte
	buf := make([]byte, 32*1024)
	overall := time.Now().Add(6 * time.Second)
	for {
		state, perr := strictParseUpstreamRequest(raw)
		switch state {
		case boundaryComplete:
			_ = conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
			n, err := conn.Read(buf)
			if n > 0 {
				raw = append(raw, buf[:n]...)
				continue
			}
			_ = err
			return vectorUpstreamResult{raw: raw, complete: true}
		case boundaryInvalid:
			_ = conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
			for {
				n, err := conn.Read(buf)
				if n > 0 {
					raw = append(raw, buf[:n]...)
					continue
				}
				_ = err
				break
			}
			return vectorUpstreamResult{raw: raw, err: perr}
		}
		if time.Now().After(overall) {
			if len(raw) == 0 {
				return vectorUpstreamResult{raw: raw, err: fmt.Errorf("RFC 9112 §6.3: upstream connection received no request before timeout")}
			}
			return vectorUpstreamResult{raw: raw, err: fmt.Errorf("RFC 9112 §6.3: upstream request remained incomplete (message boundary desync)")}
		}
		deadline := time.Now().Add(200 * time.Millisecond)
		if len(raw) == 0 {
			deadline = time.Now().Add(2 * time.Second)
		}
		if deadline.After(overall) {
			deadline = overall
		}
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if n > 0 {
			raw = append(raw, buf[:n]...)
			continue
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if len(raw) > 0 {
					return vectorUpstreamResult{raw: raw, err: fmt.Errorf("RFC 9112 §6.3: incomplete forwarded request after idle (message boundary desync)")}
				}
				continue
			}
			if errors.Is(err, io.EOF) {
				if len(raw) == 0 {
					return vectorUpstreamResult{raw: raw, err: fmt.Errorf("RFC 9112 §6.3: upstream connection closed with no request")}
				}
				st, pe := strictParseUpstreamRequest(raw)
				if st == boundaryComplete {
					return vectorUpstreamResult{raw: raw, complete: true}
				}
				if pe == nil {
					pe = fmt.Errorf("RFC 9112 §6.3: incomplete forwarded request at EOF (message boundary desync)")
				}
				return vectorUpstreamResult{raw: raw, err: pe}
			}
			return vectorUpstreamResult{raw: raw, err: err}
		}
	}
}

func (u *vectorUpstream) handle(conn net.Conn) {
	defer conn.Close()
	res := readForwardedCapture(conn)
	u.mu.Lock()
	ch := u.cur
	u.mu.Unlock()
	if ch != nil {
		ch <- res
	}
	if res.complete {
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	}
}

func runGuardianRow(proxyAddr string, up *vectorUpstream, c guardianCase) error {
	ch := up.setRow()
	consumed := false
	defer func() {
		if !consumed {
			select {
			case <-ch:
			case <-time.After(250 * time.Millisecond):
			}
		}
	}()
	raw := buildGuardianRaw(c)
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("%s %s: dial proxy: %w", c.File, c.Name, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write(raw); err != nil {
		return fmt.Errorf("%s %s: write %q: %w", c.File, c.Name, raw, err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	m, err := ReadResponse(bufio.NewReader(conn), false)
	if err != nil {
		return fmt.Errorf("%s %s: read proxy response after sending %q: %w (RFC 9112 §6.3 requires one unambiguous forward or a 4xx refusal)",
			c.File, c.Name, raw, err)
	}
	if m.StatusCode >= 400 && m.StatusCode < 500 {
		select {
		case res := <-ch:
			consumed = true
			return fmt.Errorf("%s %s: proxy returned %d but forwarded bytes upstream %q (RFC 9112 §6.3)",
				c.File, c.Name, m.StatusCode, res.raw)
		case <-time.After(25 * time.Millisecond):
		}
		return nil
	}
	var res vectorUpstreamResult
	select {
	case res = <-ch:
		consumed = true
	case <-time.After(time.Second):
		return fmt.Errorf("%s %s: proxy returned %d without an observable upstream request; sent %q (RFC 9112 §6.3)",
			c.File, c.Name, m.StatusCode, raw)
	}
	if !res.complete {
		reason := "ambiguous forwarded request"
		if res.err != nil {
			reason = res.err.Error()
		}
		return fmt.Errorf("%s %s: proxy forwarded %q; %s; client response %d %q",
			c.File, c.Name, res.raw, reason, m.StatusCode, string(m.Body))
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("%s %s: proxy returned %d after forwarding one unambiguous request %q",
			c.File, c.Name, m.StatusCode, res.raw)
	}
	return nil
}

func runGuardianSubset(ctx context.Context, cc *CaseContext, catalogueID string) error {
	all, err := loadGuardianVectors()
	if err != nil {
		return err
	}
	var rows []guardianCase
	for _, c := range all {
		if guardianCatalogueID(c) == catalogueID {
			rows = append(rows, c)
		}
	}
	if len(rows) == 0 {
		return fmt.Errorf("no guardian vectors assigned to %s", catalogueID)
	}
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := startVectorUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.addr, nil)
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := WaitPseudonym(ctx, p); err != nil {
		return err
	}
	var failures []string
	for _, c := range rows {
		if err := runGuardianRow(p.Addr, up, c); err != nil {
			failures = append(failures, err.Error())
			if len(failures) >= 5 {
				failures = append(failures, fmt.Sprintf("... and %d more rows", len(rows)-len(failures)))
				break
			}
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, " | "))
	}
	return nil
}

var sfVectorFiles = []string{
	"list.json",
	"token.json",
	"token-generated.json",
	"string.json",
	"string-generated.json",
	"param-list.json",
	"item.json",
}

type sfVectorRow struct {
	Name       string   `json:"name"`
	Raw        []string `json:"raw"`
	HeaderType string   `json:"header_type"`
	Expected   any      `json:"expected"`
	MustFail   bool     `json:"must_fail"`
	CanFail    bool     `json:"can_fail"`
}

func loadSFVectors() ([]sfVectorRow, error) {
	dir, err := ContractDir()
	if err != nil {
		return nil, err
	}
	base := filepath.Join(dir, "vectors", "structured-field-tests")
	var all []sfVectorRow
	for _, name := range sfVectorFiles {
		data, err := os.ReadFile(filepath.Join(base, name))
		if err != nil {
			return nil, err
		}
		var rows []sfVectorRow
		dec := json.NewDecoder(strings.NewReader(string(data)))
		dec.UseNumber()
		if err := dec.Decode(&rows); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for i := range rows {
			rows[i].Name = name + " :: " + rows[i].Name
			// Convert JSON numbers in expected into float64 as the parser returns.
			exp, err := normalizeSFExpected(rows[i].Expected)
			if err != nil {
				return nil, fmt.Errorf("%s row %q: %w", name, rows[i].Name, err)
			}
			rows[i].Expected = exp
		}
		all = append(all, rows...)
	}
	if len(all) != 569 {
		return nil, fmt.Errorf("loaded %d structured-field rows, want 569", len(all))
	}
	return all, nil
}

func normalizeSFExpected(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return nil, err
		}
		return f, nil
	case []any:
		out := make([]any, len(x))
		for i := range x {
			nv, err := normalizeSFExpected(x[i])
			if err != nil {
				return nil, err
			}
			out[i] = nv
		}
		return out, nil
	default:
		return v, nil
	}
}

func validateProxyStatusValue(value string, wantToken string) error {
	parsed, err := parseSFList([]string{value})
	if err != nil {
		return fmt.Errorf("Proxy-Status %q is not a valid RFC 8941 list: %w", value, err)
	}
	list, ok := parsed.([]any)
	if !ok || len(list) != 1 {
		return fmt.Errorf("Proxy-Status %q: want a list of one item, got %#v", value, parsed)
	}
	item, ok := list[0].([]any)
	if !ok || len(item) != 2 {
		return fmt.Errorf("Proxy-Status %q: malformed item %#v", value, item)
	}
	bare, ok := item[0].(map[string]any)
	if !ok || bare["__type"] != "token" || bare["value"] != "spnego-proxy" {
		return fmt.Errorf("Proxy-Status %q: proxy name want token spnego-proxy, got %#v", value, item[0])
	}
	params, ok := item[1].([]any)
	if !ok || len(params) != 1 {
		return fmt.Errorf("Proxy-Status %q: want exactly one error parameter, got %#v", value, item[1])
	}
	pair, ok := params[0].([]any)
	if !ok || len(pair) != 2 || pair[0] != "error" {
		return fmt.Errorf("Proxy-Status %q: want error parameter, got %#v", value, params[0])
	}
	tok, ok := pair[1].(map[string]any)
	if !ok || tok["__type"] != "token" || tok["value"] != wantToken {
		return fmt.Errorf("Proxy-Status %q: error want token %s, got %#v", value, wantToken, pair[1])
	}
	return nil
}

func runStructuredFieldVectors(ctx context.Context, cc *CaseContext) error {
	rows, err := loadSFVectors()
	if err != nil {
		return err
	}
	var failures []string
	used, failed := 0, 0
	for _, row := range rows {
		used++
		var got any
		var perr error
		switch row.HeaderType {
		case "list":
			got, perr = parseSFList(row.Raw)
		case "item":
			got, perr = parseSFItem(row.Raw)
		default:
			perr = fmt.Errorf("unsupported header_type %q", row.HeaderType)
		}
		if row.MustFail {
			if perr == nil {
				failures = append(failures, fmt.Sprintf("%s: must_fail but parsed %#v", row.Name, got))
			}
		} else if row.CanFail && perr != nil {
			// Acceptable failure per vector definition.
		} else if perr != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", row.Name, perr))
		} else if !reflect.DeepEqual(got, row.Expected) {
			failures = append(failures, fmt.Sprintf("%s: parsed %#v, expected %#v", row.Name, got, row.Expected))
		}
		if len(failures) > 0 && failed == 0 {
			failed = used
		}
		if len(failures) >= 5 {
			break
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("structured-field vectors (%d rows loaded, failing around row %d): %s",
			used, failed, strings.Join(failures, " | "))
	}

	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()

	type scenario struct {
		status int
		token  string
		req    string
	}
	var emitted []string
	var scenFailures []string
	check := func(tag string, m *Message, wantStatus int, wantToken string) {
		if m.StatusCode != wantStatus {
			scenFailures = append(scenFailures, fmt.Sprintf("%s: status want %d, got %d", tag, wantStatus, m.StatusCode))
		}
		vals := m.Values("Proxy-Status")
		if len(vals) != 1 {
			scenFailures = append(scenFailures, fmt.Sprintf("%s: Proxy-Status field lines want 1, got %q", tag, vals))
			return
		}
		if err := validateProxyStatusValue(vals[0], wantToken); err != nil {
			scenFailures = append(scenFailures, fmt.Sprintf("%s: %v", tag, err))
		}
		emitted = append(emitted, vals[0])
	}

	p, err := cc.startProxy(ctx, k, up.Addr, nil)
	if err != nil {
		return err
	}
	pseudo, err := WaitPseudonym(ctx, p)
	if err != nil {
		_ = p.Stop()
		return err
	}
	for _, sc := range []scenario{
		{400, "http_request_error", "GARBAGE\r\n\r\n"},
		{502, "proxy_loop_detected", "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nVia: 1.1 " + pseudo + "\r\n\r\n"},
		{403, "http_request_denied", "CONNECT example.com:25 HTTP/1.1\r\nHost: example.com:25\r\n\r\n"},
	} {
		m, err := sendRequestAndRead(p.Addr, sc.req)
		if err != nil {
			scenFailures = append(scenFailures, fmt.Sprintf("%s request: %v", sc.token, err))
			continue
		}
		check(sc.token, m, sc.status, sc.token)
	}
	_ = p.Stop()

	p2, err := cc.startProxy(ctx, k, "127.0.0.1:1", nil)
	if err != nil {
		return err
	}
	m, err := sendRequestAndRead(p2.Addr, testGET)
	_ = p2.Stop()
	if err != nil {
		scenFailures = append(scenFailures, fmt.Sprintf("connection_refused request: %v", err))
	} else {
		check("connection_refused", m, 502, "connection_refused")
	}

	rawAddr, stopRaw, err := startRawTarget(func(c net.Conn) {
		_, _ = ReadRequest(bufio.NewReader(c), false)
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n")
	})
	if err != nil {
		return err
	}
	defer stopRaw()
	p3, err := cc.startProxy(ctx, k, rawAddr, nil)
	if err != nil {
		return err
	}
	m, err = sendRequestAndRead(p3.Addr, testGET)
	_ = p3.Stop()
	if err != nil {
		scenFailures = append(scenFailures, fmt.Sprintf("http_protocol_error request: %v", err))
	} else {
		check("http_protocol_error", m, 502, "http_protocol_error")
	}

	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	p4, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-file", pw)
	if err != nil {
		return err
	}
	m, err = sendRequestAndRead(p4.Addr, testGET)
	_ = p4.Stop()
	if err != nil {
		scenFailures = append(scenFailures, fmt.Sprintf("proxy_internal_error request: %v", err))
	} else {
		check("proxy_internal_error", m, 502, "proxy_internal_error")
	}

	if len(emitted) < 6 {
		scenFailures = append(scenFailures, fmt.Sprintf("only %d Proxy-Status values emitted, want 6", len(emitted)))
	}
	if len(scenFailures) > 0 {
		return fmt.Errorf("Proxy-Status values: %s", strings.Join(scenFailures, " | "))
	}
	return nil
}

func init() {
	for _, id := range []string{"STD-E1", "STD-E4", "STD-E5", "STD-E6"} {
		id := id
		registerCoded(CodedCase{
			ID:        "guardian-" + strings.ToLower(strings.TrimPrefix(id, "STD-")),
			Catalogue: id,
			Catches:   "proxy forwards an http-desync-guardian vector so upstream sees an ambiguous message boundary instead of refusing with 4xx",
			Parallel:  true,
			Run: func(ctx context.Context, cc *CaseContext) error {
				return runGuardianSubset(ctx, cc, id)
			},
		})
	}
	registerCoded(CodedCase{
		ID:        "structured-fields-proxy-status",
		Catalogue: "STD-A3",
		Catches:   "strict RFC 8941 parser rejects imported list/token/string vectors or a Proxy-Status value the proxy emits",
		Parallel:  true,
		Run:       runStructuredFieldVectors,
	})
	_ = env.Limits{}
}
