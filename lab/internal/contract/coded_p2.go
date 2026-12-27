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
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func (b *lockedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.b.Bytes()...)
}

type capturedProxy struct {
	Addr    string
	cmd     *exec.Cmd
	stdout  *lockedBuffer
	stderr  *lockedBuffer
	done    chan struct{}
	waitErr error
	stopMu  sync.Mutex
	stopped bool
}

func envList(extra map[string]string) []string {
	var out []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == "NO_PROXY" || name == "no_proxy" {
			continue
		}
		if _, over := extra[name]; over {
			continue
		}
		out = append(out, kv)
	}
	for name, value := range extra {
		out = append(out, name+"="+value)
	}
	return out
}

func spawnCapturedProxy(ctx context.Context, name string, args []string, extraEnv map[string]string, addr string) (*capturedProxy, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = envList(extraEnv)
	out, errb := &lockedBuffer{}, &lockedBuffer{}
	cmd.Stdout = out
	cmd.Stderr = errb
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	cp := &capturedProxy{Addr: addr, cmd: cmd, stdout: out, stderr: errb, done: make(chan struct{})}
	go func() {
		cp.waitErr = cmd.Wait()
		close(cp.done)
	}()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-cp.done:
			return nil, fmt.Errorf("proxy exited before listening: %v; stderr: %s", cp.waitErr, tailLines(errb.String(), 15))
		default:
		}
		if strings.Contains(errb.String(), `"msg":"listening"`) {
			return cp, nil
		}
		time.Sleep(15 * time.Millisecond)
	}
	cp.stop()
	return nil, fmt.Errorf("proxy did not log listening; stderr: %s", tailLines(errb.String(), 15))
}

func startCapturedProxy(ctx context.Context, cc *CaseContext, k *env.KDC, upstream string, extraEnv map[string]string, flags ...string) (*capturedProxy, error) {
	port, err := env.FreePort()
	if err != nil {
		return nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	args := []string{
		"-addr", addr, "-proxy", upstream,
		"-config", k.Krb5Conf, "-user", k.User, "-realm", k.Realm,
		"-password-file", k.PasswordFile, "-spn", k.SPN,
	}
	args = append(args, flags...)
	return spawnCapturedProxy(ctx, cc.Bin, args, extraEnv, addr)
}

func startLowFDProxy(ctx context.Context, cc *CaseContext, k *env.KDC, upstream string, limit int, flags ...string) (*capturedProxy, error) {
	port, err := env.FreePort()
	if err != nil {
		return nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	proxyArgs := []string{
		"-addr", addr, "-proxy", upstream,
		"-config", k.Krb5Conf, "-user", k.User, "-realm", k.Realm,
		"-password-file", k.PasswordFile, "-spn", k.SPN,
	}
	proxyArgs = append(proxyArgs, flags...)
	args := append([]string{"-c", `lim="$1"; shift; ulimit -n "$lim"; exec "$@"`, "sh", strconv.Itoa(limit), cc.Bin}, proxyArgs...)
	return spawnCapturedProxy(ctx, "/bin/sh", args, nil, addr)
}

func (p *capturedProxy) Wait(timeout time.Duration) (int, error) {
	select {
	case <-p.done:
		if p.waitErr == nil {
			return 0, nil
		}
		var ee *exec.ExitError
		if errors.As(p.waitErr, &ee) {
			return ee.ExitCode(), nil
		}
		return -1, p.waitErr
	case <-time.After(timeout):
		return -1, fmt.Errorf("proxy did not exit within %s", timeout)
	}
}

func (p *capturedProxy) stop() {
	p.stopMu.Lock()
	if p.stopped {
		p.stopMu.Unlock()
		return
	}
	p.stopped = true
	p.stopMu.Unlock()
	select {
	case <-p.done:
		return
	default:
	}
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
	}
}

func strictJSONLogs(stderr []byte) ([]map[string]any, error) {
	var out []map[string]any
	for i, line := range strings.Split(string(stderr), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			return out, fmt.Errorf("stderr line %d is not a JSON object: %q (%v)", i+1, line, err)
		}
		out = append(out, obj)
	}
	return out, nil
}

func logEntriesMatching(stderr []byte, msg string) []map[string]any {
	var out []map[string]any
	for _, entry := range JSONLogs(stderr) {
		if entry["msg"] == msg {
			out = append(out, entry)
		}
	}
	return out
}

func logMessages(stderr []byte) string {
	var msgs []string
	for _, entry := range JSONLogs(stderr) {
		msgs = append(msgs, fmt.Sprintf("%v:%v", entry["level"], entry["msg"]))
	}
	return strings.Join(msgs, ", ")
}

func waitEntry(ctx context.Context, p *capturedProxy, msg string, timeout time.Duration) (map[string]any, error) {
	deadline := time.Now().Add(timeout)
	for {
		for _, entry := range JSONLogs(p.stderr.Bytes()) {
			if entry["msg"] == msg {
				return entry, nil
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("log %q not found; stderr:\n%s", msg, tailLines(p.stderr.String(), 15))
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func runForwarded2IDs(ctx context.Context, cc *CaseContext) error {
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
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-forwarded")
	if err != nil {
		return err
	}
	defer p.Stop()
	const n = 8
	seen := map[string]bool{}
	for i := 0; i < n; i++ {
		m, err := sendRequestAndRead(p.Addr, testGET)
		if err != nil {
			return fmt.Errorf("request %d: %w", i+1, err)
		}
		if m.StatusCode != 200 {
			return fmt.Errorf("request %d: status want 200, got %d", i+1, m.StatusCode)
		}
	}
	reqs := up.Requests()
	if len(reqs) < n {
		return fmt.Errorf("upstream saw %d requests, want %d", len(reqs), n)
	}
	for i := 0; i < n; i++ {
		v := reqs[i].Joined("Forwarded")
		if !strings.HasPrefix(v, "for=_") || !strings.HasSuffix(v, ";proto=http") {
			return fmt.Errorf("request %d Forwarded: want for=_[0-9a-f]{8};proto=http, got %q", i+1, v)
		}
		id := strings.TrimSuffix(strings.TrimPrefix(v, "for="), ";proto=http")
		if len(id) != 9 {
			return fmt.Errorf("request %d Forwarded id %q: want _ + 8 hex chars", i+1, id)
		}
		for _, c := range id[1:] {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return fmt.Errorf("request %d Forwarded id %q is not lowercase hex", i+1, id)
			}
		}
		if seen[id] {
			return fmt.Errorf("request %d repeated Forwarded id %q", i+1, id)
		}
		seen[id] = true
	}
	return nil
}

func runM3UDP(ctx context.Context, cc *CaseContext) error {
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
	p, err := cc.startProxy(ctx, k, up.Addr, nil)
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := WaitPseudonym(ctx, p); err != nil {
		return err
	}
	// No UDP socket may be bound on the proxy's TCP address.
	pc, err := net.ListenPacket("udp", p.Addr)
	if err != nil {
		return fmt.Errorf("UDP socket is bound on proxy address %s: %w", p.Addr, err)
	}
	_ = pc.Close()
	conn, err := net.DialTimeout("udp", p.Addr, 2*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := conn.Write([]byte("PRI * HTTP/3.0\r\n\r\n")); err != nil {
		_ = conn.Close()
		return err
	}
	buf := make([]byte, 256)
	n, rerr := conn.Read(buf)
	_ = conn.Close()
	if n > 0 {
		return fmt.Errorf("HTTP/3/UDP response received: %q", string(buf[:n]))
	}
	if rerr == nil {
		return errors.New("UDP read returned no data and no error")
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		// No UDP socket replied: expected.
	} else if !strings.Contains(strings.ToLower(rerr.Error()), "refused") {
		return fmt.Errorf("UDP probe failed unexpectedly: %v", rerr)
	}
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return fmt.Errorf("TCP request after UDP probe: %w", err)
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("TCP request after UDP probe: status want 200, got %d", m.StatusCode)
	}
	return nil
}

func runLimits2(ctx context.Context, cc *CaseContext) error {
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
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-read-timeout", "50ms")
	if err != nil {
		return err
	}
	defer p.Stop()

	// Silent client: 400 http_request_error after about the read timeout, then close.
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	t0 := time.Now()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	m, err := ReadResponse(bufio.NewReader(conn), false)
	elapsed := time.Since(t0)
	_ = conn.Close()
	if err != nil {
		return fmt.Errorf("silent client response: %w", err)
	}
	if err := expectProxyError(m, 400, "http_request_error", httpRequestErrBody); err != nil {
		return fmt.Errorf("silent client: %w", err)
	}
	if elapsed < 25*time.Millisecond || elapsed > 2*time.Second {
		return fmt.Errorf("silent client read timeout: elapsed %s, want about 50ms", elapsed)
	}

	// Partial request headers stall: likewise rejected at the read timeout.
	conn, err = net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Part: "); err != nil {
		_ = conn.Close()
		return err
	}
	m, err = ReadResponse(bufio.NewReader(conn), false)
	_ = conn.Close()
	if err != nil {
		return fmt.Errorf("partial headers response: %w", err)
	}
	if err := expectProxyError(m, 400, "http_request_error", httpRequestErrBody); err != nil {
		return fmt.Errorf("partial headers: %w", err)
	}

	// Streaming body longer than the header read timeout, and observable before
	// the full body is sent.
	firstChunk := make(chan struct{})
	var firstOnce sync.Once
	upstreamErr := make(chan error, 1)
	rawAddr, stopRaw, err := startRawTarget(func(c net.Conn) {
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, "POST http://example.com/stream HTTP/1.1") {
			upstreamErr <- fmt.Errorf("raw upstream first line %q err %v", line, err)
			return
		}
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				upstreamErr <- err
				return
			}
			if l == "\r\n" {
				break
			}
		}
		buf := make([]byte, 1024)
		if _, err := io.ReadFull(br, buf); err != nil {
			upstreamErr <- fmt.Errorf("read first body chunk: %w", err)
			return
		}
		firstOnce.Do(func() { close(firstChunk) })
		if string(buf) != strings.Repeat("A", 1024) {
			upstreamErr <- fmt.Errorf("first body chunk wrong: %q", string(buf[:min(len(buf), 16)]))
			return
		}
		rest := make([]byte, 3*1024)
		if _, err := io.ReadFull(br, rest); err != nil {
			upstreamErr <- fmt.Errorf("read rest of body: %w", err)
			return
		}
		if string(rest) != strings.Repeat("B", 3*1024) {
			upstreamErr <- errors.New("rest of body wrong")
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
		upstreamErr <- nil
	})
	if err != nil {
		return err
	}
	defer stopRaw()
	p2, err := cc.startProxy(ctx, k, rawAddr, nil, "-read-timeout", "50ms")
	if err != nil {
		return err
	}
	defer p2.Stop()
	conn, err = net.DialTimeout("tcp", p2.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	head := "POST http://example.com/stream HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4096\r\n\r\n"
	if _, err := io.WriteString(conn, head+strings.Repeat("A", 1024)); err != nil {
		_ = conn.Close()
		return err
	}
	streamed := true
	select {
	case <-firstChunk:
	case <-time.After(2 * time.Second):
		streamed = false
	}
	time.Sleep(60 * time.Millisecond) // exceed header timeout while body is still open
	if _, err := io.WriteString(conn, strings.Repeat("B", 3*1024)); err != nil {
		_ = conn.Close()
		return fmt.Errorf("send rest of body: %w", err)
	}
	resp, err := ReadResponse(bufio.NewReader(conn), false)
	_ = conn.Close()
	if err != nil {
		return fmt.Errorf("streamed body response: %w", err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "OK" {
		return fmt.Errorf("streamed body response: want 200 OK, got %d %q", resp.StatusCode, string(resp.Body))
	}
	if !streamed {
		return errors.New("body was not streamed to upstream before the full body arrived")
	}
	select {
	case err := <-upstreamErr:
		if err != nil {
			return fmt.Errorf("raw upstream: %w", err)
		}
	case <-time.After(2 * time.Second):
		return errors.New("raw upstream did not finish")
	}

	// No 64 KiB header-line cap: a 128 KiB header line is forwarded intact.
	p3, err := cc.startProxy(ctx, k, up.Addr, nil)
	if err != nil {
		return err
	}
	defer p3.Stop()
	big := strings.Repeat("x", 128<<10)
	conn, err = net.DialTimeout("tcp", p3.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	req := "GET http://example.com/big HTTP/1.1\r\nHost: example.com\r\nX-Large: " + big + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return err
	}
	resp, err = ReadResponse(bufio.NewReader(conn), false)
	_ = conn.Close()
	if err != nil {
		return fmt.Errorf("large header response: %w", err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("large header response: status want 200, got %d body %q", resp.StatusCode, string(resp.Body))
	}
	reqs := up.Requests()
	if len(reqs) == 0 {
		return errors.New("large header request not seen upstream")
	}
	got := reqs[len(reqs)-1].Joined("X-Large")
	if len(got) != len(big) {
		return fmt.Errorf("large header forwarded length %d, want %d", len(got), len(big))
	}
	return nil
}

func runLog1(ctx context.Context, cc *CaseContext) error {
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

	check := func(tag string, stderr []byte, wantDebug bool) error {
		entries, err := strictJSONLogs(stderr)
		if err != nil {
			return fmt.Errorf("%s: %w", tag, err)
		}
		levels := map[string]bool{}
		for _, e := range entries {
			t, ok := e["time"].(string)
			if !ok || t == "" {
				return fmt.Errorf("%s: log missing non-empty time string: %v", tag, e)
			}
			lvl, ok := e["level"].(string)
			if !ok || !map[string]bool{"DEBUG": true, "INFO": true, "WARN": true, "ERROR": true}[lvl] {
				return fmt.Errorf("%s: bad level %v in %v", tag, e["level"], e)
			}
			m, ok := e["msg"].(string)
			if !ok || m == "" {
				return fmt.Errorf("%s: log missing non-empty msg: %v", tag, e)
			}
			levels[lvl] = true
		}
		if !wantDebug && levels["DEBUG"] {
			return fmt.Errorf("%s: DEBUG log emitted without -debug", tag)
		}
		if wantDebug && !levels["DEBUG"] {
			return fmt.Errorf("%s: no DEBUG log emitted with -debug", tag)
		}
		return nil
	}

	p, err := startCapturedProxy(ctx, cc, k, up.Addr, nil)
	if err != nil {
		return err
	}
	pseudo := ""
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		if ps := parsePseudonym(p.stderr.Bytes()); ps != "" {
			pseudo = ps
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pseudo == "" {
		p.stop()
		return fmt.Errorf("no listening log with via_pseudonym; stderr: %s", tailLines(p.stderr.String(), 8))
	}
	for _, req := range []string{
		testGET,
		"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nVia: 1.1 " + pseudo + "\r\n\r\n",
		"GARBAGE\r\n\r\n",
	} {
		if _, err := sendRequestAndRead(p.Addr, req); err != nil {
			p.stop()
			return err
		}
	}
	time.Sleep(150 * time.Millisecond)
	if p.stdout.String() != "" {
		p.stop()
		return fmt.Errorf("stdout not empty on normal run: %q", p.stdout.String())
	}
	stderr := append([]byte(nil), p.stderr.Bytes()...)
	p.stop()
	if err := check("normal", stderr, false); err != nil {
		return err
	}
	entries, _ := strictJSONLogs(stderr)
	levels := map[string]bool{}
	for _, e := range entries {
		if l, ok := e["level"].(string); ok {
			levels[l] = true
		}
	}
	for _, want := range []string{"INFO", "WARN", "ERROR"} {
		if !levels[want] {
			return fmt.Errorf("normal run missing %s log; got: %s", want, logMessages(stderr))
		}
	}

	// -debug lowers level to DEBUG.
	p2, err := startCapturedProxy(ctx, cc, k, up.Addr, nil, "-debug")
	if err != nil {
		return err
	}
	if _, err := sendRequestAndRead(p2.Addr, testGET); err != nil {
		p2.stop()
		return err
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		entries := JSONLogs(p2.stderr.Bytes())
		for _, e := range entries {
			if e["level"] == "DEBUG" {
				goto debugSeen
			}
		}
		if time.Now().After(deadline) {
			p2.stop()
			return fmt.Errorf("no DEBUG log with -debug; got: %s", logMessages(p2.stderr.Bytes()))
		}
		time.Sleep(20 * time.Millisecond)
	}
debugSeen:
	if p2.stdout.String() != "" {
		p2.stop()
		return fmt.Errorf("stdout not empty on -debug run: %q", p2.stdout.String())
	}
	stderr2 := append([]byte(nil), p2.stderr.Bytes()...)
	p2.stop()
	if err := check("debug", stderr2, true); err != nil {
		return err
	}

	// stdout is reserved for -version.
	code, out, errText, err := runBinary(ctx, cc.Bin, nil, "-version")
	if err != nil {
		return err
	}
	if code != 0 || !strings.HasPrefix(out, "spnego-proxy version ") {
		return fmt.Errorf("-version: exit=%d stdout=%q stderr=%q", code, out, errText)
	}
	if errText != "" {
		return fmt.Errorf("-version wrote stderr: %q", errText)
	}
	return nil
}

func runLog2(ctx context.Context, cc *CaseContext) error {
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

	find := func(stderr []byte, msg string) []map[string]any { return logEntriesMatching(stderr, msg) }
	checkListening := func(cp *capturedProxy) (map[string]any, error) {
		entries := find(cp.stderr.Bytes(), "listening")
		if len(entries) == 0 {
			return nil, fmt.Errorf("no listening log; got: %s", logMessages(cp.stderr.Bytes()))
		}
		e := entries[0]
		for _, f := range []string{"addr", "proxy", "via_pseudonym"} {
			v, ok := e[f]
			if !ok || v == nil || v == "" {
				return nil, fmt.Errorf("listening missing %s: %v", f, e)
			}
		}
		if e["addr"] != cp.Addr {
			return nil, fmt.Errorf("listening addr: want %s, got %v", cp.Addr, e["addr"])
		}
		if e["proxy"] != up.Addr {
			return nil, fmt.Errorf("listening proxy: want %s, got %v", up.Addr, e["proxy"])
		}
		return e, nil
	}

	// Defaults: max_conns 512 present, no noproxy log.
	cp, err := startCapturedProxy(ctx, cc, k, up.Addr, nil)
	if err != nil {
		return err
	}
	e, err := checkListening(cp)
	if err != nil {
		cp.stop()
		return err
	}
	mc, ok := e["max_conns"].(float64)
	if !ok || mc != 512 {
		cp.stop()
		return fmt.Errorf("default listening max_conns: want 512, got %v", e["max_conns"])
	}
	if len(find(cp.stderr.Bytes(), "noproxy bypass configured")) != 0 {
		cp.stop()
		return fmt.Errorf("default run logged noproxy bypass configured")
	}
	cp.stop()

	// Flag noproxy, max_conns 10, insecure TLS warning.
	cp2, err := startCapturedProxy(ctx, cc, k, up.Addr, map[string]string{"NO_PROXY": "env.example"},
		"-noproxy", "flag.example", "-max-conns", "10", "-upstream-tls-insecure")
	if err != nil {
		return err
	}
	e2, err := checkListening(cp2)
	if err != nil {
		cp2.stop()
		return err
	}
	if mc, ok := e2["max_conns"].(float64); !ok || mc != 10 {
		cp2.stop()
		return fmt.Errorf("listening max_conns: want 10, got %v", e2["max_conns"])
	}
	nps := find(cp2.stderr.Bytes(), "noproxy bypass configured")
	if len(nps) != 1 {
		cp2.stop()
		return fmt.Errorf("noproxy bypass configured count: want 1, got %d; got: %s", len(nps), logMessages(cp2.stderr.Bytes()))
	}
	if nps[0]["patterns"] != "flag.example" || nps[0]["source"] != "flag" {
		cp2.stop()
		return fmt.Errorf("noproxy log: want patterns=flag.example source=flag, got %v", nps[0])
	}
	var insecure map[string]any
	for _, entry := range JSONLogs(cp2.stderr.Bytes()) {
		if entry["msg"] == "upstream TLS certificate verification is disabled" {
			insecure = entry
			break
		}
	}
	if insecure == nil || insecure["level"] != "WARN" {
		cp2.stop()
		return fmt.Errorf("insecure TLS warning: want WARN log, got %v; logs: %s", insecure, logMessages(cp2.stderr.Bytes()))
	}
	cp2.stop()

	// -max-conns 0 omits max_conns.
	cp3, err := startCapturedProxy(ctx, cc, k, up.Addr, nil, "-max-conns", "0")
	if err != nil {
		return err
	}
	e3, err := checkListening(cp3)
	if err != nil {
		cp3.stop()
		return err
	}
	if _, ok := e3["max_conns"]; ok {
		cp3.stop()
		return fmt.Errorf("listening with -max-conns 0 must omit max_conns, got %v", e3["max_conns"])
	}
	cp3.stop()

	// NO_PROXY env only: source env.
	cp4, err := startCapturedProxy(ctx, cc, k, up.Addr, map[string]string{"NO_PROXY": "env.example"})
	if err != nil {
		return err
	}
	nps4 := find(cp4.stderr.Bytes(), "noproxy bypass configured")
	if len(nps4) != 1 {
		cp4.stop()
		return fmt.Errorf("env noproxy log count: want 1, got %d; got: %s", len(nps4), logMessages(cp4.stderr.Bytes()))
	}
	if nps4[0]["patterns"] != "env.example" || nps4[0]["source"] != "env" {
		cp4.stop()
		return fmt.Errorf("env noproxy log: want patterns=env.example source=env, got %v", nps4[0])
	}
	cp4.stop()
	return nil
}

func runLog4(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var failures []string
	fail := func(format string, args ...any) {
		failures = append(failures, fmt.Sprintf(format, args...))
	}
	checkLog := func(tag string, stderr []byte, msg, level string, fields ...string) {
		var found map[string]any
		for _, e := range JSONLogs(stderr) {
			if e["msg"] == msg {
				found = e
				break
			}
		}
		if found == nil {
			fail("%s: missing log msg %q; got: %s", tag, msg, logMessages(stderr))
			return
		}
		if found["level"] != level {
			fail("%s: log %q level want %s, got %v", tag, msg, level, found["level"])
		}
		if err := requireFields(found, fields...); err != nil {
			fail("%s: %v", tag, err)
		}
	}
	upstreamReply := func(tag, reply, request string, wantStatus int) string {
		addr, stop, err := startRawTarget(func(c net.Conn) {
			_, _ = ReadRequest(bufio.NewReader(c), false)
			_, _ = io.WriteString(c, reply)
		})
		if err != nil {
			fail("%s: start raw upstream: %v", tag, err)
			return ""
		}
		defer stop()
		p, err := cc.startProxy(ctx, k, addr, nil)
		if err != nil {
			fail("%s: start proxy: %v", tag, err)
			return ""
		}
		defer p.Stop()
		m, err := sendRequestAndRead(p.Addr, request)
		if err != nil {
			fail("%s: request: %v", tag, err)
			return ""
		}
		if m.StatusCode != wantStatus {
			fail("%s: status want %d, got %d", tag, wantStatus, m.StatusCode)
		}
		time.Sleep(100 * time.Millisecond)
		return string(p.Stderr())
	}

	// Invalid upstream Content-Length.
	stderr := upstreamReply("invalid-cl",
		"HTTP/1.1 200 OK\r\nContent-Length: not-a-number\r\n\r\n",
		testGET, 502)
	if stderr != "" {
		checkLog("invalid-cl", []byte(stderr), "invalid Content-Length in upstream response", "ERROR",
			"error", "error_type", "client_addr", "upstream_addr")
		for _, e := range JSONLogs([]byte(stderr)) {
			if e["msg"] == "invalid Content-Length in upstream response" &&
				e["error_type"] != "http_protocol_error" {
				fail("invalid-cl: error_type want http_protocol_error, got %v", e["error_type"])
			}
		}
	}

	// Malformed upstream header byte.
	stderr = upstreamReply("malformed-header",
		"HTTP/1.1 200 OK\r\nX-Evil: foo\x07bar\r\nContent-Length: 0\r\n\r\n",
		testGET, 502)
	if stderr != "" {
		// Which parser stage rejects the octet is not judged (STD-E6), so
		// either stage's event will do.
		msg, level := "malformed upstream response header", "ERROR"
		if strings.Contains(stderr, "unparseable upstream response") {
			msg, level = "unparseable upstream response", "WARN"
		}
		checkLog("malformed-header", []byte(stderr), msg, level,
			"error", "error_type", "client_addr", "upstream_addr")
	}

	// Unparseable upstream HTTP.
	stderr = upstreamReply("unparseable",
		"NOT HTTP\r\n\r\n", testGET, 502)
	if stderr != "" {
		checkLog("unparseable", []byte(stderr), "unparseable upstream response", "WARN",
			"error", "error_type", "client_addr", "upstream_addr")
		for _, e := range JSONLogs([]byte(stderr)) {
			if e["msg"] == "unparseable upstream response" &&
				e["error_type"] != "http_protocol_error" {
				fail("unparseable: error_type want http_protocol_error, got %v", e["error_type"])
			}
		}
	}

	// TE/CL conflict on request and response.
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil)
	if err != nil {
		up.Close()
		return err
	}
	_, _ = sendRequestAndRead(p.Addr, "GET http://example.com/e1 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n0\r\n\r\n")
	time.Sleep(100 * time.Millisecond)
	stderr = string(p.Stderr())
	p.Stop()
	up.Close()
	checkLog("te-cl-request", []byte(stderr), "TE/CL conflict resolved", "WARN",
		"direction", "action", "transfer_encoding", "content_length")

	stderr = upstreamReply("te-cl-response",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		testGET, 200)
	if stderr != "" {
		checkLog("te-cl-response", []byte(stderr), "TE/CL conflict resolved", "WARN",
			"direction", "action", "transfer_encoding", "content_length")
	}

	// Tunnel idle timeout logs Debug with from/to.
	targetAddr, stopTarget, err := startRawTarget(func(c net.Conn) {
		buf := make([]byte, 64)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
		}
	})
	if err != nil {
		return err
	}
	defer stopTarget()
	p2, conn, _, err := directTunnel(ctx, cc, k, targetAddr, "120ms", "-debug")
	if err != nil {
		return err
	}
	time.Sleep(400 * time.Millisecond)
	_ = conn.Close()
	time.Sleep(100 * time.Millisecond)
	stderr = string(p2.Stderr())
	p2.Stop()
	checkLog("tunnel-idle", []byte(stderr), "tunnel closed after idle timeout", "DEBUG", "from", "to")

	if len(failures) > 0 {
		return errors.New(strings.Join(failures, " | "))
	}
	return nil
}

func runLog5(ctx context.Context, cc *CaseContext) error {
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
	pw, err := copyPasswordFile(k, "wrong-password-1\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-password-file", pw, "-cb-threshold", "3", "-cb-timeout", "250ms")
	if err != nil {
		return err
	}
	defer p.Stop()
	for i := 0; i < 3; i++ {
		if i > 0 {
			if err := os.WriteFile(pw, []byte(fmt.Sprintf("wrong-password-%d\n", i+1)), 0o600); err != nil {
				return err
			}
		}
		m, err := sendRequestAndRead(p.Addr, testGET)
		if err != nil {
			return err
		}
		if m.StatusCode != 502 || string(m.Body) != credentialErrBody {
			return fmt.Errorf("trip attempt %d: want 502 credential body, got %d %q", i+1, m.StatusCode, string(m.Body))
		}
	}
	time.Sleep(350 * time.Millisecond)
	if err := os.WriteFile(pw, []byte(k.Password+"\n"), 0o600); err != nil {
		return err
	}
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("probe request: status want 200, got %d body %q", m.StatusCode, string(m.Body))
	}
	time.Sleep(100 * time.Millisecond)
	events := logEntriesMatching(p.Stderr(), "circuit breaker state change")
	if len(events) < 3 {
		return fmt.Errorf("circuit breaker state change logs: want at least 3, got %d; logs: %s",
			len(events), logMessages(p.Stderr()))
	}
	want := [][2]string{{"closed", "open"}, {"open", "half-open"}, {"half-open", "closed"}}
	// There may be extra events from the probe path; match the required ordered prefix.
	for i, w := range want {
		e := events[i]
		if e["level"] != "WARN" {
			return fmt.Errorf("state change %d: level want WARN, got %v", i+1, e["level"])
		}
		if e["name"] != "spnego-token" {
			return fmt.Errorf("state change %d: name want spnego-token, got %v", i+1, e["name"])
		}
		if e["from"] != w[0] || e["to"] != w[1] {
			return fmt.Errorf("state change %d: want %s->%s, got %v->%v", i+1, w[0], w[1], e["from"], e["to"])
		}
	}
	return nil
}

func runLog7(ctx context.Context, cc *CaseContext) error {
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

	// Timely drain.
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-drain-timeout", "3s")
	if err != nil {
		return err
	}
	if _, err := WaitPseudonym(ctx, p); err != nil {
		_ = p.Stop()
		return err
	}
	// The proxies write their first line before they handle signals, and serve
	// after that. So an answer shows that the signal starts the drain.
	if _, err := sendRequestAndRead(p.Addr, testGET); err != nil {
		_ = p.Stop()
		return fmt.Errorf("a request before the signal: %w", err)
	}
	if err := p.Signal(syscall.SIGTERM); err != nil {
		_ = p.Stop()
		return err
	}
	code, err := p.Wait(5 * time.Second)
	if err != nil {
		_ = p.Stop()
		return fmt.Errorf("timely drain wait: %w", err)
	}
	logs := string(p.Stderr())
	_ = p.Stop()
	if code != 0 {
		return fmt.Errorf("timely drain exit code: want 0, got %d", code)
	}
	entries, err := strictJSONLogs([]byte(logs))
	if err != nil {
		return err
	}
	var shutdownIdx, drainedIdx = -1, -1
	for i, e := range entries {
		if e["msg"] == "shutting down, draining connections..." {
			if e["level"] != "INFO" {
				return fmt.Errorf("shutdown log level want INFO, got %v", e["level"])
			}
			shutdownIdx = i
		}
		if e["msg"] == "all connections drained" {
			if e["level"] != "INFO" {
				return fmt.Errorf("drained log level want INFO, got %v", e["level"])
			}
			drainedIdx = i
		}
	}

	if shutdownIdx < 0 || drainedIdx < 0 || drainedIdx < shutdownIdx {
		return fmt.Errorf("timely shutdown logs wrong: shutdown=%d drained=%d; logs: %s", shutdownIdx, drainedIdx, logMessages([]byte(logs)))
	}

	// Drain timeout with a held in-flight response.
	gotReq := make(chan struct{})
	stopOrigin := make(chan struct{})
	originAddr, stopRaw, err := startRawTarget(func(c net.Conn) {
		br := bufio.NewReader(c)
		if _, err := ReadRequest(br, false); err != nil {
			return
		}
		select {
		case <-gotReq:
		default:
			close(gotReq)
		}
		<-stopOrigin
	})
	if err != nil {
		return err
	}
	defer stopRaw()
	defer close(stopOrigin)
	p2, err := cc.startProxy(ctx, k, originAddr, nil, "-noproxy", "*", "-drain-timeout", "200ms")
	if err != nil {
		return err
	}
	defer p2.Stop()
	host := originAddr
	conn, err := net.DialTimeout("tcp", p2.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)); err != nil {
		return err
	}
	select {
	case <-gotReq:
	case <-time.After(4 * time.Second):
		return errors.New("origin did not receive held request")
	}
	if err := p2.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	code2, err := p2.Wait(5 * time.Second)
	if err != nil {
		return fmt.Errorf("drain timeout wait: %w", err)
	}
	logs2 := string(p2.Stderr())
	if code2 != 0 {
		return fmt.Errorf("drain timeout exit code: want 0, got %d", code2)
	}
	entries2, err := strictJSONLogs([]byte(logs2))
	if err != nil {
		return err
	}
	shutdownIdx, timeoutIdx := -1, -1
	for i, e := range entries2 {
		if e["msg"] == "shutting down, draining connections..." {
			if e["level"] != "INFO" {
				return fmt.Errorf("drain timeout shutdown log level want INFO, got %v", e["level"])
			}
			shutdownIdx = i
		}
		if e["msg"] == "drain timeout exceeded, forcing exit" {
			if e["level"] != "WARN" {
				return fmt.Errorf("drain timeout log level want WARN, got %v", e["level"])
			}
			timeoutIdx = i
		}
	}
	if shutdownIdx < 0 || timeoutIdx < 0 || timeoutIdx < shutdownIdx {
		return fmt.Errorf("drain timeout logs wrong: shutdown=%d timeout=%d; logs: %s", shutdownIdx, timeoutIdx, logMessages([]byte(logs2)))
	}
	return nil
}

func parseRetryDuration(v any) (time.Duration, bool) {
	switch x := v.(type) {
	case string:
		d, err := time.ParseDuration(x)
		return d, err == nil
	case float64:
		return time.Duration(int64(x)), true
	case json.Number:
		n, err := x.Int64()
		return time.Duration(n), err == nil
	default:
		return 0, false
	}
}

func runAcceptBackoff(ctx context.Context, cc *CaseContext, checkResetAndCancel bool) error {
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
	cp, err := startLowFDProxy(ctx, cc, k, up.Addr, 32, "-read-timeout", "30s")
	if err != nil {
		return err
	}
	defer cp.stop()

	var clients []net.Conn
	openClients := func(n int) error {
		for i := 0; i < n; i++ {
			c, err := net.DialTimeout("tcp", cp.Addr, 2*time.Second)
			if err != nil {
				return fmt.Errorf("fill connection %d: %w", i+1, err)
			}
			clients = append(clients, c)
		}
		return nil
	}
	closeClients := func() {
		for _, c := range clients {
			_ = c.Close()
		}
		clients = nil
	}
	defer closeClients()
	if err := openClients(96); err != nil {
		return err
	}
	wantDelays := []time.Duration{
		5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond,
		40 * time.Millisecond, 80 * time.Millisecond, 160 * time.Millisecond,
		320 * time.Millisecond, 640 * time.Millisecond, time.Second, time.Second,
	}
	waitEntries := func(minCount int, timeout time.Duration) []map[string]any {
		deadline := time.Now().Add(timeout)
		for {
			entries := logEntriesMatching(cp.stderr.Bytes(), "accept error")
			if len(entries) >= minCount || time.Now().After(deadline) {
				return entries
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	entries := waitEntries(10, 8*time.Second)
	if len(entries) < 10 {
		return fmt.Errorf("accept error logs: want at least 10, got %d; logs: %s", len(entries), logMessages(cp.stderr.Bytes()))
	}
	// A descriptor that start-up still held can come free after the first errors.
	// Then one more accept succeeds, and the delay rightly starts again. That may
	// happen once; after it the whole sequence has to follow.
	for i := 1; i < 4; i++ {
		if got, ok := parseRetryDuration(entries[i]["retry_in"]); ok && got == wantDelays[0] {
			if entries = waitEntries(10+i, 8*time.Second); len(entries) < 10+i {
				return fmt.Errorf("accept error logs after a restart: want at least %d, got %d", 10+i, len(entries))
			}
			entries = entries[i:]
			break
		}
	}
	for i, want := range wantDelays {
		e := entries[i]
		if e["level"] != "ERROR" {
			return fmt.Errorf("accept error %d: level want ERROR, got %v", i+1, e["level"])
		}
		if err := requireFields(e, "error", "retry_in"); err != nil {
			return fmt.Errorf("accept error %d: %w", i+1, err)
		}
		got, ok := parseRetryDuration(e["retry_in"])
		if !ok || got != want {
			return fmt.Errorf("accept error %d: retry_in want %s, got %v", i+1, want, e["retry_in"])
		}
	}

	if !checkResetAndCancel {
		// FEAT-LOG-8 also asserts shutdown interrupts the wait; do it here while
		// the loop is in a 1s backoff wait.
		t0 := time.Now()
		if err := cp.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			return err
		}
		code, err := cp.Wait(3 * time.Second)
		elapsed := time.Since(t0)
		if err != nil {
			return fmt.Errorf("shutdown during accept backoff: %w", err)
		}
		if code != 0 {
			return fmt.Errorf("shutdown during accept backoff exit code: want 0, got %d", code)
		}
		if elapsed > 700*time.Millisecond {
			return fmt.Errorf("shutdown waited %s in accept backoff, expected interruption under 700ms", elapsed)
		}
		return nil
	}

	// Reset after a successful accept: close the first batch, wait out the
	// current backoff, then refill and expect the next error delay to be 5ms.
	beforeReset := len(logEntriesMatching(cp.stderr.Bytes(), "accept error"))
	closeClients()
	time.Sleep(1300 * time.Millisecond)
	beforeBatch := len(logEntriesMatching(cp.stderr.Bytes(), "accept error"))
	if err := openClients(96); err != nil {
		return err
	}
	var resetEntry map[string]any
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cur := logEntriesMatching(cp.stderr.Bytes(), "accept error")
		if len(cur) > beforeBatch {
			resetEntry = cur[beforeBatch]
			break
		}
		// An old pending error can appear immediately after close; if it logs
		// before the batch, keep waiting for the first error after a success.
		if len(cur) > beforeReset && resetEntry == nil {
			// not yet
		}
		time.Sleep(10 * time.Millisecond)
	}
	if resetEntry == nil {
		return fmt.Errorf("no accept error after refill; logs: %s", logMessages(cp.stderr.Bytes()))
	}
	got, ok := parseRetryDuration(resetEntry["retry_in"])
	if !ok || got != 5*time.Millisecond {
		return fmt.Errorf("first retry_in after successful accept: want 5ms, got %v; logs: %s",
			resetEntry["retry_in"], logMessages(cp.stderr.Bytes()))
	}

	// Wait until the refilled batch reaches a 1s wait, then cancel during it.
	deadline = time.Now().Add(6 * time.Second)
	var oneSecondAt time.Time
	for time.Now().Before(deadline) {
		cur := logEntriesMatching(cp.stderr.Bytes(), "accept error")
		for i := len(cur) - 1; i >= beforeBatch; i-- {
			d, ok := parseRetryDuration(cur[i]["retry_in"])
			if ok && d == time.Second {
				oneSecondAt = time.Now()
				break
			}
		}
		if !oneSecondAt.IsZero() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if oneSecondAt.IsZero() {
		return fmt.Errorf("backoff did not reach 1s after reset; logs: %s", logMessages(cp.stderr.Bytes()))
	}
	t0 := time.Now()
	if err := cp.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	code, err := cp.Wait(3 * time.Second)
	elapsed := time.Since(t0)
	if err != nil {
		return fmt.Errorf("cancel during backoff: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("cancel during backoff exit code: want 0, got %d", code)
	}
	if elapsed > 700*time.Millisecond {
		return fmt.Errorf("cancel during 1s backoff took %s, expected interruption under 700ms", elapsed)
	}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "m3-udp-unsupported", Catalogue: "STD-M3", Catches: "binds a UDP socket, returns an HTTP/3 response, or breaks the TCP listener", Parallel: true,
		Run: func(ctx context.Context, cc *CaseContext) error { return runM3UDP(ctx, cc) }})
	registerCoded(CodedCase{ID: "forwarded-2-unique-ids", Catalogue: "FEAT-FORWARDED-2", Catches: "Forwarded id malformed, not _ + 8 lowercase hex, or repeated across requests", Parallel: true, Run: runForwarded2IDs})
	registerCoded(CodedCase{ID: "limits-2-read-timeout-streaming", Catalogue: "FEAT-LIMITS-2", Catches: "no read timeout, timeout during a body, buffered body, or an artificial small header cap", Run: runLimits2})
	registerCoded(CodedCase{ID: "log-1-json-stderr", Parallel: true, Catalogue: "FEAT-LOG-1", Catches: "human text on stderr, missing time/level/msg, DEBUG without -debug, or stdout noise", Run: runLog1})
	registerCoded(CodedCase{ID: "log-2-startup-fields", Parallel: true, Catalogue: "FEAT-LOG-2", Catches: "startup/listening/noproxy/insecure TLS log fields or max_conns presence wrong", Run: runLog2})
	registerCoded(CodedCase{ID: "log-4-event-fields", Parallel: true, Catalogue: "FEAT-LOG-4", Catches: "response error, TE/CL conflict, or tunnel idle log message/level/fields wrong", Run: runLog4})
	registerCoded(CodedCase{ID: "log-5-breaker-states", Parallel: true, Catalogue: "FEAT-LOG-5", Catches: "circuit breaker state change Warn log missing or wrong name/from/to", Run: runLog5})
	registerCoded(CodedCase{ID: "log-7-shutdown-events", Parallel: true, Catalogue: "FEAT-LOG-7", Catches: "shutdown/drain logs missing, wrong level, or out of order", Run: runLog7})
	registerCoded(CodedCase{ID: "log-8-accept-errors", Parallel: true, Catalogue: "FEAT-LOG-8", Catches: "accept error log fields or retry_in backoff wrong, or shutdown does not interrupt wait", Run: func(ctx context.Context, cc *CaseContext) error {
		return runAcceptBackoff(ctx, cc, false)
	}})
	registerCoded(CodedCase{ID: "limits-3-accept-backoff", Parallel: true, Catalogue: "FEAT-LIMITS-3", Catches: "accept backoff intervals wrong, no reset after success, or cancellation not interrupting wait", Run: func(ctx context.Context, cc *CaseContext) error {
		return runAcceptBackoff(ctx, cc, true)
	}})
}
