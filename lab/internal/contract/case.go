package contract

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// ResponseExpect is the assertion for one HTTP response read from the proxy.
type ResponseExpect struct {
	ProbeReuse  bool           `json:"probe_reuse,omitempty"`
	Status      *int           `json:"status,omitempty"`
	StatusOneOf []int          `json:"status_one_of,omitempty"`
	StatusLine  string         `json:"status_line,omitempty"`
	Proto       string         `json:"proto,omitempty"`
	Method      string         `json:"method,omitempty"`
	Headers     []HeaderExpect `json:"headers,omitempty"`
	Body        *string        `json:"body,omitempty"`
	BodyBase64  *string        `json:"body_base64,omitempty"`
	Connect     bool           `json:"connect,omitempty"`
	Trailers    []HeaderExpect `json:"trailers,omitempty"`
}

// ClientStep is one step on the client-facing TCP connection.
type ClientStep struct {
	Op           string          `json:"op"`
	Text         string          `json:"text,omitempty"`
	Base64       string          `json:"base64,omitempty"`
	WaitMS       int             `json:"wait_ms,omitempty"`
	MinElapsedMS int             `json:"min_elapsed_ms,omitempty"`
	N            int             `json:"n,omitempty"`
	Until        string          `json:"until,omitempty"`
	Eof          bool            `json:"eof,omitempty"`
	Expect       *ResponseExpect `json:"expect,omitempty"`
}

// CaseFile is one declarative black-box case in lab/contract/cases/*.json.
type CaseFile struct {
	ID          string            `json:"id"`
	Catalogue   string            `json:"catalogue"`
	Description string            `json:"description,omitempty"`
	Catches     string            `json:"catches,omitempty"`
	Flags       []string          `json:"flags,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	Parallel    *bool             `json:"parallel,omitempty"`
	Upstream    []ConnScript      `json:"upstream,omitempty"`
	Target      []ConnScript      `json:"target,omitempty"`
	Client      []ClientStep      `json:"client"`
	TimeoutMS   int               `json:"timeout_ms,omitempty"`
}

func (c CaseFile) IsParallel() bool {
	if c.Parallel == nil {
		return true
	}
	return *c.Parallel
}

func LoadCaseFiles(casesDir string) ([]CaseFile, error) {
	entries, err := os.ReadDir(casesDir)
	if err != nil {
		return nil, err
	}
	var files []CaseFile
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		path := filepath.Join(casesDir, ent.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var c CaseFile
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if c.ID == "" || c.Catalogue == "" {
			return nil, fmt.Errorf("%s: missing id or catalogue", path)
		}
		files = append(files, c)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].ID < files[j].ID })
	return files, nil
}

func decodeStepBytes(text, b64 string, vars Vars) ([]byte, error) {
	if b64 != "" {
		return base64.StdEncoding.DecodeString(b64)
	}
	return []byte(vars.expand(text)), nil
}

// RunClientSteps executes the declarative client script against proxyAddr.
func RunClientSteps(ctx context.Context, proxyAddr string, steps []ClientStep, vars Vars, totalTimeout time.Duration) error {
	if totalTimeout <= 0 {
		totalTimeout = 12 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()
	// Start before dial. The proxy can accept before DialContext returns,
	// and a busy client may run late after the handshake.
	dialStart := time.Now()
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	stepTimeout := 6 * time.Second
	if totalTimeout > 2*time.Second && totalTimeout/2 < stepTimeout {
		stepTimeout = totalTimeout / 2
	}
	readTimeout := func() {
		_ = conn.SetReadDeadline(time.Now().Add(stepTimeout))
	}
	writeTimeout := func() {
		_ = conn.SetWriteDeadline(time.Now().Add(stepTimeout))
	}

	for i, st := range steps {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("client step %d (%s): context: %w", i+1, st.Op, err)
		}
		if st.Op == "send" {
			vars.SentAt = time.Now()
		}
		if err := runClientStep(conn, br, st, vars, readTimeout, writeTimeout); err != nil {
			return fmt.Errorf("client step %d (%s): %w", i+1, st.Op, err)
		}
		if st.Op == "expect_closed" && st.MinElapsedMS > 0 {
			if elapsed := time.Since(dialStart); elapsed < time.Duration(st.MinElapsedMS)*time.Millisecond {
				return fmt.Errorf("client step %d: closed after %s, want at least %d ms from dial", i+1, elapsed, st.MinElapsedMS)
			}
		}
	}
	return nil
}

func runClientStep(conn net.Conn, br *bufio.Reader, st ClientStep, vars Vars, readTimeout, writeTimeout func()) error {
	switch st.Op {
	case "send":
		data, err := decodeStepBytes(st.Text, st.Base64, vars)
		if err != nil {
			return err
		}
		writeTimeout()
		if _, err := conn.Write(data); err != nil {
			return fmt.Errorf("write: %w", err)
		}
		return nil
	case "expect":
		if st.Expect == nil {
			return errors.New("expect step needs expect object")
		}
		readTimeout()
		m, err := ReadResponseFor(br, st.Expect.Connect, st.Expect.Method)
		if err != nil {
			return fmt.Errorf("read response: %w", err)
		}
		if err := checkResponse(m, st.Expect, vars); err != nil {
			return err
		}
		if st.Expect.ProbeReuse {
			if err := errorConnection(m, false); err != nil {
				return err
			}
			writeTimeout()
			readTimeout()
			return probeReuse(conn, br)
		}
		return nil
	case "expect_raw":
		readTimeout()
		var data []byte
		var err error
		switch {
		case st.Until != "":
			data, err = readUntil(br, []byte(vars.expand(st.Until)), 0, false, 0)
		case st.N > 0:
			buf := make([]byte, st.N)
			_, err = io.ReadFull(br, buf)
			data = buf
		case st.Eof:
			data, err = io.ReadAll(br)
		default:
			data, err = io.ReadAll(br)
		}
		if err != nil {
			return fmt.Errorf("expect_raw read: %w (got %q)", err, string(data))
		}
		if st.Base64 != "" {
			want, derr := base64.StdEncoding.DecodeString(st.Base64)
			if derr != nil {
				return derr
			}
			if !bytes.Equal(data, want) {
				return fmt.Errorf("raw bytes: want base64 %q, got %q", st.Base64, string(data))
			}
			return nil
		}
		if st.Until != "" && st.Text == "" {
			return nil // reading up to the marker is the whole assertion
		}
		want := vars.expand(st.Text)
		if string(data) != want {
			return fmt.Errorf("raw bytes: want %q, got %q", want, string(data))
		}
		return nil
	case "read_exact":
		if st.N <= 0 {
			return errors.New("read_exact needs n > 0")
		}
		readTimeout()
		buf := make([]byte, st.N)
		_, err := io.ReadFull(br, buf)
		if err != nil {
			return fmt.Errorf("read_exact %d: %w (got %q)", st.N, err, string(buf))
		}
		if st.Text != "" || st.Base64 != "" {
			want, derr := decodeStepBytes(st.Text, st.Base64, vars)
			if derr != nil {
				return derr
			}
			if !bytes.Equal(buf, want) {
				return fmt.Errorf("bytes: want %q, got %q", string(want), string(buf))
			}
		}
		return nil
	case "read_until_eof":
		readTimeout()
		data, err := io.ReadAll(br)
		if err != nil {
			return fmt.Errorf("read_until_eof: %w (got %q)", err, string(data))
		}
		if st.Text != "" || st.Base64 != "" {
			want, derr := decodeStepBytes(st.Text, st.Base64, vars)
			if derr != nil {
				return derr
			}
			if !bytes.Equal(data, want) {
				return fmt.Errorf("bytes: want %q, got %q", string(want), string(data))
			}
		}
		return nil
	case "half_close":
		cw, ok := conn.(interface{ CloseWrite() error })
		if !ok {
			return errors.New("connection cannot CloseWrite")
		}
		return cw.CloseWrite()
	case "close":
		return conn.Close()
	case "wait":
		d := time.Duration(st.WaitMS) * time.Millisecond
		if d <= 0 {
			d = 100 * time.Millisecond
		}
		time.Sleep(d)
		return nil
	case "expect_closed":
		readTimeout()
		buf := make([]byte, 256)
		n, err := br.Read(buf)
		if n > 0 {
			return fmt.Errorf("expected closed connection, got %d byte(s): %q", n, string(buf[:n]))
		}
		if err == nil {
			return errors.New("read returned no data and no error")
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return errors.New("connection stayed open (read timed out)")
		}
		return nil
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
			return errors.New("unexpected read result")
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			_ = conn.SetReadDeadline(time.Time{})
			return nil
		}
		return fmt.Errorf("connection closed while expecting no data: %w", err)
	default:
		return fmt.Errorf("unknown client step op %q", st.Op)
	}
}

func checkResponse(m *Message, exp *ResponseExpect, vars Vars) error {
	if exp.Status != nil && m.StatusCode != *exp.Status {
		return fmt.Errorf("status: want %d, got %d (status line %q)", *exp.Status, m.StatusCode, m.StatusLine)
	}
	if len(exp.StatusOneOf) > 0 {
		ok := false
		for _, want := range exp.StatusOneOf {
			if m.StatusCode == want {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("status: want one of %v, got %d (status line %q)", exp.StatusOneOf, m.StatusCode, m.StatusLine)
		}
	}
	if exp.StatusLine != "" {
		want := vars.expand(exp.StatusLine)
		if m.StatusLine != want {
			return fmt.Errorf("status line: want %q, got %q", want, m.StatusLine)
		}
	}
	if proto, _, _ := strings.Cut(m.StatusLine, " "); exp.Proto != "" && proto != exp.Proto {
		return fmt.Errorf("response protocol: want %q, got status line %q", exp.Proto, m.StatusLine)
	}
	if err := checkHeaders(m.Fields, exp.Headers, vars, "response headers"); err != nil {
		return err
	}
	if err := checkBody(exp.Body, exp.BodyBase64, m.Body, vars); err != nil {
		return err
	}
	if len(exp.Trailers) > 0 {
		if err := checkHeaders(m.Trailers, exp.Trailers, vars, "response trailers"); err != nil {
			return err
		}
	}
	return nil
}

func masksBase64(s string) bool {
	_, err := base64.StdEncoding.DecodeString(s)
	return err == nil
}

// ExecuteDeclarative runs one declarative case with the shared KDC.
func ExecuteDeclarative(ctx context.Context, c CaseFile, k *env.KDC, bin string, baseEnv map[string]string) error {
	if c.Catches == "" {
		// P0 catches are enforced in the catalogue test; keep runtime lenient so
		// scratch cases during development still run.
	}
	timeout := time.Duration(c.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 30 * time.Second // the start of the proxy is slow on a busy host
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	vars := Vars{}
	targetSrv, err := startOptionalScripted("target", c.Target, vars)
	if err != nil {
		return err
	}
	if targetSrv != nil {
		vars.TargetPort = targetSrv.Port()
	}
	upSrv, err := StartScripted("upstream", c.Upstream, vars)
	if err != nil {
		if targetSrv != nil {
			targetSrv.Close()
		}
		return err
	}
	vars.UpstreamPort = upSrv.Port()
	defer upSrv.Close()
	if targetSrv != nil {
		defer targetSrv.Close()
	}
	if targetSrv != nil {
		targetSrv.SetVars(vars)
	}
	upSrv.SetVars(vars)

	flags := make([]string, len(c.Flags))
	for i, f := range c.Flags {
		flags[i] = vars.expand(f)
	}
	merged := map[string]string{}
	for k2, v := range baseEnv {
		merged[k2] = v
	}
	for k2, v := range c.Env {
		merged[k2] = v
	}
	proxy, err := startProxyRetry(ctx, bin, k, upSrv.Addr(), env.Limits{Workers: 2}, merged, flags...)
	if err != nil {
		return fmt.Errorf("start proxy: %w", err)
	}
	defer proxy.Stop()
	vars.ProxyAddr = proxy.Addr
	if targetSrv != nil {
		targetSrv.SetVars(vars)
	}
	upSrv.SetVars(vars)

	pseudonym, err := WaitPseudonym(ctx, proxy)
	if err != nil {
		return err
	}
	vars.Pseudonym = pseudonym
	if targetSrv != nil {
		targetSrv.SetVars(vars)
	}
	upSrv.SetVars(vars)

	clientErr := RunClientSteps(ctx, proxy.Addr, c.Client, vars, timeout)
	// Give scripted servers a short grace to finish after the client is done.
	finishGrace := 3 * time.Second
	upErrs := upSrv.Finish(finishGrace)
	var tgtErrs []string
	if targetSrv != nil {
		tgtErrs = targetSrv.Finish(finishGrace)
	}
	if clientErr != nil {
		var extra []string
		extra = append(extra, upErrs...)
		extra = append(extra, tgtErrs...)
		if len(extra) > 0 {
			return fmt.Errorf("%w\nserver assertions: %s\nproxy stderr:\n%s", clientErr, strings.Join(extra, "; "), tailLines(string(proxy.Stderr()), 40))
		}
		return fmt.Errorf("%w\nproxy stderr:\n%s", clientErr, tailLines(string(proxy.Stderr()), 40))
	}
	if len(upErrs) > 0 {
		return fmt.Errorf("upstream assertions: %s\nproxy stderr:\n%s", strings.Join(upErrs, "; "), tailLines(string(proxy.Stderr()), 40))
	}
	if len(upSrv.tokens) > 0 {
		book := newTokenBook(k)
		for i, auth := range upSrv.tokens {
			if _, err := book.read(auth, fmt.Sprintf("upstream transmission %d", i+1)); err != nil {
				return err
			}
		}
	}
	if len(tgtErrs) > 0 {
		return fmt.Errorf("target assertions: %s\nproxy stderr:\n%s", strings.Join(tgtErrs, "; "), tailLines(string(proxy.Stderr()), 40))
	}
	return nil
}

func startOptionalScripted(name string, scripts []ConnScript, vars Vars) (*ScriptedServer, error) {
	if len(scripts) == 0 {
		return nil, nil
	}
	return StartScripted(name, scripts, vars)
}

// WaitPseudonym reads the listening JSON log line from the proxy's stderr.
func WaitPseudonym(ctx context.Context, p *env.Proxy) (string, error) {
	deadline := time.Now().Add(4 * time.Second)
	for {
		if pseudo := parsePseudonym(p.Stderr()); pseudo != "" {
			return pseudo, nil
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("no listening log with via_pseudonym; stderr: %s", tailLines(string(p.Stderr()), 8))
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func parsePseudonym(stderr []byte) string {
	for _, line := range strings.Split(string(stderr), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			continue
		}
		if obj["msg"] == "listening" {
			if v, ok := obj["via_pseudonym"].(string); ok && v != "" {
				return v
			}
		}
	}
	return ""
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// JSONLogs parses JSON log lines from stderr.
func JSONLogs(stderr []byte) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(string(stderr), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err == nil {
			out = append(out, obj)
		}
	}
	return out
}
