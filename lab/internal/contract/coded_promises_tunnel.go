package contract

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// This file holds the black-box contract cases for the tunnel promises
// adopted in lab/spec/rules/tunnel.md (TUNNEL-4, 6, 7, 9, 15, 16, 17, 19
// and 20). Each case accepts the Freedom and Undecided clauses of its rule
// and uses a 1 s tolerance for measured times.

const (
	ptF      = 5 * time.Second
	ptTol    = time.Second
	ptTunnel = "tunnel closed"
)

// ---------------------------------------------------------------------------
// Shared helpers (kept in this file so the breaker promise cases can live
// beside it without sharing symbols).

type ptConn struct {
	srv      *ptServer
	idx      int
	raw      *net.TCPConn
	conn     net.Conn
	isTLS    bool
	accepted time.Time
	closeMu  sync.Once
}

func (c *ptConn) Close() {
	c.closeMu.Do(func() { _ = c.raw.Close() })
}

func (c *ptConn) Reset() {
	c.closeMu.Do(func() {
		_ = c.raw.SetLinger(0)
		_ = c.raw.Close()
	})
}

func (c *ptConn) CloseWrite() error {
	if cw, ok := c.conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("connection cannot CloseWrite")
}

type ptServer struct {
	addr      string
	ln        net.Listener
	tlsConf   *tls.Config
	closed    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
	mu        sync.Mutex
	conns     map[*ptConn]struct{}
	accepted  int
	errs      []string
}

func ptStartServer(tlsConf *tls.Config, handler func(*ptConn)) (*ptServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &ptServer{
		addr:    ln.Addr().String(),
		ln:      ln,
		tlsConf: tlsConf,
		closed:  make(chan struct{}),
		conns:   make(map[*ptConn]struct{}),
	}
	s.wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tc, ok := c.(*net.TCPConn)
			if !ok {
				_ = c.Close()
				continue
			}
			pc := &ptConn{srv: s, raw: tc, conn: tc, accepted: time.Now()}
			s.mu.Lock()
			pc.idx = s.accepted
			s.accepted++
			s.conns[pc] = struct{}{}
			s.mu.Unlock()
			s.wg.Go(func() {
				defer func() {
					_ = tc.Close()
					s.mu.Lock()
					delete(s.conns, pc)
					s.mu.Unlock()
				}()
				if s.tlsConf != nil {
					tc2 := tls.Server(tc, s.tlsConf)
					_ = tc.SetDeadline(time.Now().Add(8 * time.Second))
					if err := tc2.Handshake(); err != nil {
						s.AddErr("connection %d TLS handshake: %v", pc.idx+1, err)
						return
					}
					_ = tc.SetDeadline(time.Time{})
					pc.conn = tc2
					pc.isTLS = true
					if st := tc2.ConnectionState(); st.Version != tls.VersionTLS13 && s.tlsConf.MaxVersion == tls.VersionTLS13 {
						s.AddErr("connection %d negotiated TLS %#x, want TLS 1.3", pc.idx+1, st.Version)
						return
					}
				}
				handler(pc)
			})
		}
	})
	return s, nil
}

func (s *ptServer) Addr() string { return s.addr }

func (s *ptServer) AddErr(format string, args ...any) {
	s.mu.Lock()
	s.errs = append(s.errs, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

func (s *ptServer) Errors() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.errs...)
}

func (s *ptServer) Accepted() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepted
}

func (s *ptServer) Close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.raw.Close()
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

// ptReadStream reads a connection continuously, as a side that reads all the
// time does.
type ptReadStream struct {
	mu   sync.Mutex
	data []byte
	err  error
	at   time.Time
	done chan struct{}
}

func ptStartStream(r io.Reader) *ptReadStream {
	s := &ptReadStream{done: make(chan struct{})}
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				s.mu.Lock()
				s.data = append(s.data, buf[:n]...)
				s.mu.Unlock()
			}
			if err != nil {
				s.mu.Lock()
				s.err = err
				s.at = time.Now()
				s.mu.Unlock()
				close(s.done)
				return
			}
		}
	}()
	return s
}

func (s *ptReadStream) Snapshot() ([]byte, error, bool) {
	select {
	case <-s.done:
		s.mu.Lock()
		defer s.mu.Unlock()
		return append([]byte(nil), s.data...), s.err, true
	default:
		s.mu.Lock()
		defer s.mu.Unlock()
		return append([]byte(nil), s.data...), nil, false
	}
}

func (s *ptReadStream) WaitLen(n int, timeout time.Duration) ([]byte, bool) {
	deadline := time.Now().Add(timeout)
	for {
		select {
		case <-s.done:
			data, _, _ := s.Snapshot()
			return data, len(data) >= n
		default:
		}
		s.mu.Lock()
		l := len(s.data)
		s.mu.Unlock()
		if l >= n {
			data, _, _ := s.Snapshot()
			return data, true
		}
		if time.Now().After(deadline) {
			data, _, _ := s.Snapshot()
			return data, false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (s *ptReadStream) Wait(timeout time.Duration) (data []byte, err error, at time.Time, timedOut bool) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-s.done:
		s.mu.Lock()
		defer s.mu.Unlock()
		return append([]byte(nil), s.data...), s.err, s.at, false
	case <-t.C:
		data, _, _ := s.Snapshot()
		return data, nil, time.Time{}, true
	}
}

func ptIsReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED)
}

func ptPrefixCheck(label string, got, want []byte) error {
	if bytes.HasPrefix(want, got) {
		return nil
	}
	return fmt.Errorf("%s: received bytes are not a prefix of what was sent: got %s, want a prefix of %s",
		label, rawSnippet(got, 128), rawSnippet(want, 128))
}

func ptSplitTarget(raw string) (string, int, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil || host == "" || portStr == "" {
		return "", 0, false
	}
	for _, r := range portStr {
		if r < '0' || r > '9' {
			return "", 0, false
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	return strings.ToLower(host), port, true
}

// ptSameTarget compares CONNECT targets as TUNNEL-4 Freedom requires: the
// host without case and the port as a number (leading zeros free).
func ptSameTarget(got, want string) bool {
	gh, gp, gok := ptSplitTarget(got)
	wh, wp, wok := ptSplitTarget(want)
	if gok && wok {
		return gh == wh && gp == wp
	}
	return strings.TrimSpace(got) == strings.TrimSpace(want)
}

func ptLogTargetMatches(v any, want string) bool {
	s, ok := v.(string)
	return ok && ptSameTarget(s, want)
}

func ptJSONLogEntries(stderr []byte) []ptLogEntry {
	var out []ptLogEntry
	for _, line := range strings.Split(string(stderr), "\n") {
		raw := strings.TrimSpace(line)
		if raw == "" || !strings.HasPrefix(raw, "{") {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(raw), &obj); err == nil {
			out = append(out, ptLogEntry{raw: raw, obj: obj})
		}
	}
	return out
}

type ptLogEntry struct {
	raw string
	obj map[string]any
}

func ptTunnelClosedLogs(stderr []byte) []ptLogEntry {
	var out []ptLogEntry
	for _, e := range ptJSONLogEntries(stderr) {
		if e.obj["msg"] == ptTunnel {
			out = append(out, e)
		}
	}
	return out
}

func ptWaitTunnelLog(ctx context.Context, p *env.Proxy, pred func(map[string]any) bool, timeout time.Duration) (ptLogEntry, error) {
	deadline := time.Now().Add(timeout)
	for {
		for _, e := range ptTunnelClosedLogs(p.Stderr()) {
			if pred(e.obj) {
				return e, nil
			}
		}
		if time.Now().After(deadline) {
			return ptLogEntry{}, fmt.Errorf("no INFO log line msg=%q matching predicate within %s; tunnel closed lines so far: %d; stderr tail:\n%s",
				ptTunnel, timeout, len(ptTunnelClosedLogs(p.Stderr())), tailLines(string(p.Stderr()), 15))
		}
		select {
		case <-ctx.Done():
			return ptLogEntry{}, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func ptLogInt(entry map[string]any, field string) (int64, bool) {
	v, ok := entry[field]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		if n != float64(int64(n)) || n < 0 {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil || i < 0 {
			return 0, false
		}
		return i, true
	case int64:
		return n, n >= 0
	default:
		return 0, false
	}
}

func ptAddrPort(addr string) int {
	_, s, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(s)
	return p
}

func ptReadFinalHead(conn net.Conn, timeout time.Duration) (int, []HeaderField, time.Time, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(conn)
	for {
		line, err := readLineLimited(br, 1<<20)
		if err != nil {
			return 0, nil, time.Time{}, err
		}
		_, code, _, err := parseStatusLine(line)
		if err != nil {
			return 0, nil, time.Time{}, err
		}
		fields, _, err := parseFields(br)
		if err != nil {
			return 0, nil, time.Time{}, err
		}
		if code >= 100 && code < 200 && code != 101 {
			continue
		}
		return code, fields, time.Now(), nil
	}
}

func ptReadClosedFinal(conn net.Conn, timeout time.Duration) (rawHTTPResponse, []byte, error) {
	raw, endErr, timedOut := readAllClient(conn, timeout)
	if timedOut {
		return rawHTTPResponse{}, raw, fmt.Errorf("connection stayed open %s after CONNECT; raw bytes %s", timeout, rawSnippet(raw, 512))
	}
	if len(raw) == 0 {
		return rawHTTPResponse{}, raw, fmt.Errorf("no answer before connection ended (%v)", endErr)
	}
	responses, err := parseRawHTTPResponses(raw, true)
	if err != nil {
		return rawHTTPResponse{}, raw, fmt.Errorf("%w; raw bytes %s", err, rawSnippet(raw, 512))
	}
	finals := finalHTTPResponses(responses)
	if len(finals) != 1 {
		return rawHTTPResponse{}, raw, fmt.Errorf("want exactly one final answer, got %d (raw bytes %s)", len(finals), rawSnippet(raw, 512))
	}
	return finals[0], raw, nil
}

func ptDialProxy(ctx context.Context, addr string) (net.Conn, error) {
	return dialRuleProxy(ctx, addr, 3*time.Second)
}

func ptWriteConnect(conn net.Conn, target string, extra ...string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	for _, h := range extra {
		b.WriteString(h)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := io.WriteString(conn, b.String())
	return err
}

func ptOpenTunnel(conn net.Conn, target string, extra ...string) (*Message, *bufio.Reader, error) {
	if err := ptWriteConnect(conn, target, extra...); err != nil {
		return nil, nil, fmt.Errorf("write CONNECT: %w", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, true)
	if err != nil {
		return nil, nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	return resp, br, nil
}

func ptWaitProxyReceived(sender net.Conn, proxyPort int, senderPort int, timeout time.Duration) error {
	return waitProxyReceived(sender, proxyPort, senderPort, timeout)
}

func ptWaitFarProxyReceived(pc *ptConn, timeout time.Duration) error {
	remote, ok := pc.raw.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return errors.New("far side has no proxy remote address")
	}
	local, ok := pc.raw.LocalAddr().(*net.TCPAddr)
	if !ok {
		return errors.New("far side has no local address")
	}
	return waitProxyReceived(pc.raw, remote.Port, local.Port, timeout)
}

func ptFIONREAD(conn net.Conn) (int, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return 0, errors.New("connection does not expose its socket")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var avail int32
	var ierr error
	if err := raw.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(0x541B), uintptr(unsafe.Pointer(&avail)))
		if errno != 0 {
			ierr = errno
		}
	}); err != nil {
		return 0, err
	}
	if ierr != nil {
		return 0, ierr
	}
	return int(avail), nil
}

func ptProcTCPTxQueue(localPort, remotePort int) (int, bool, error) {
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 5 {
				continue
			}
			li := strings.LastIndexByte(f[1], ':')
			ri := strings.LastIndexByte(f[2], ':')
			if li < 0 || ri < 0 {
				continue
			}
			lp, err1 := strconv.ParseInt(f[1][li+1:], 16, 32)
			rp, err2 := strconv.ParseInt(f[2][ri+1:], 16, 32)
			if err1 != nil || err2 != nil || int(lp) != localPort || int(rp) != remotePort {
				continue
			}
			qparts := strings.SplitN(f[4], ":", 2)
			if len(qparts) != 2 {
				continue
			}
			tx, err := strconv.ParseInt(qparts[0], 16, 64)
			if err != nil {
				return 0, false, err
			}
			return int(tx), true, nil
		}
	}
	return 0, false, nil
}

func ptProcTCPState(localPort, remotePort int) (int, bool, error) {
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 5 {
				continue
			}
			li := strings.LastIndexByte(f[1], ':')
			ri := strings.LastIndexByte(f[2], ':')
			if li < 0 || ri < 0 {
				continue
			}
			lp, err1 := strconv.ParseInt(f[1][li+1:], 16, 32)
			rp, err2 := strconv.ParseInt(f[2][ri+1:], 16, 32)
			if err1 != nil || err2 != nil || int(lp) != localPort || int(rp) != remotePort {
				continue
			}
			st, err := strconv.ParseInt(f[3], 16, 32)
			if err != nil {
				return 0, false, err
			}
			return int(st), true, nil
		}
	}
	return 0, false, nil
}

func ptRequiredTCPTxQueue(localPort, remotePort int) (int, error) {
	tx, ok, err := ptProcTCPTxQueue(localPort, remotePort)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("socket %d->%d not found in /proc/net/tcp", localPort, remotePort)
	}
	return tx, nil
}

// ptWaitSocketReset watches the socket error of a side whose program takes
// nothing, without reading from it (so no room is opened).
func ptWaitSocketReset(conn net.Conn, timeout time.Duration, resetCh ...<-chan time.Time) (time.Time, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return time.Time{}, errors.New("connection does not expose its socket")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return time.Time{}, err
	}
	deadline := time.Now().Add(timeout)
	for {
		if len(resetCh) > 0 && resetCh[0] != nil {
			select {
			case at := <-resetCh[0]:
				return at, nil
			default:
			}
		}
		var soerr int
		var gerr error
		if err := raw.Control(func(fd uintptr) {
			soerr, gerr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_ERROR)
		}); err != nil {
			return time.Time{}, err
		}
		if gerr != nil {
			return time.Time{}, gerr
		}
		if soerr != 0 {
			if soerr == int(syscall.ECONNRESET) || soerr == int(syscall.ECONNABORTED) {
				return time.Now(), nil
			}
			return time.Now(), fmt.Errorf("socket error %d, want ECONNRESET", soerr)
		}
		if la, ok1 := conn.LocalAddr().(*net.TCPAddr); ok1 {
			if ra, ok2 := conn.RemoteAddr().(*net.TCPAddr); ok2 {
				st, ok, serr := ptProcTCPState(la.Port, ra.Port)
				if serr != nil {
					return time.Time{}, fmt.Errorf("invalid run: reading TCP state: %w", serr)
				}
				if ok {
					if st == 7 {
						return time.Now(), nil
					}
					if st == 8 {
						return time.Now(), fmt.Errorf("connection entered CLOSE_WAIT: ordinary FIN instead of reset")
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return time.Time{}, fmt.Errorf("no reset (ECONNRESET) observed within %s", timeout)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func ptNewTLS13Server(fx *tlsFixtures) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{fx.goodCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
}

// ---------------------------------------------------------------------------
// FEAT-RULE-40 / TUNNEL-15 (T1): an abort of an open tunnel ends the living
// side with a reset after an attempt to deliver what was held.

func runPtRuleTunnel15(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newTLSFixtures()
	if err != nil {
		return err
	}
	var failures []error
	for _, link := range []string{"plain", "tls13"} {
		for _, dir := range []string{"far-aborts", "client-aborts"} {
			if err := ptTunnel15Sub(ctx, cc, k, fx, link, dir); err != nil {
				failures = append(failures, fmt.Errorf("%s/%s: %w", link, dir, err))
			}
		}
		if err := ptTunnel15NormalEndSub(ctx, cc, k, fx, link); err != nil {
			failures = append(failures, fmt.Errorf("%s/normal-end-passed: %w", link, err))
		}
	}
	return errors.Join(failures...)
}

type ptNotMeasuredError struct{ err error }

func (e *ptNotMeasuredError) Error() string { return "not measured: " + e.err.Error() }
func (e *ptNotMeasuredError) Unwrap() error { return e.err }

func ptNotMeasured(format string, args ...any) error {
	return &ptNotMeasuredError{err: fmt.Errorf(format, args...)}
}

func ptPayloadEvidence(label string, got, want []byte) error {
	if !bytes.HasPrefix(want, got) {
		return fmt.Errorf("%s: received bytes are not a prefix of what was sent: got %s, want a prefix of %s",
			label, rawSnippet(got, 128), rawSnippet(want, 128))
	}
	if len(got) != len(want) {
		return ptNotMeasured("%s: receiver saw %d of %d provably sent bytes before the reset", label, len(got), len(want))
	}
	return nil
}

func ptTunnel15Sub(ctx context.Context, cc *CaseContext, k *env.KDC, fx *tlsFixtures, link, dir string) error {
	var last error
	for attempt := 1; attempt <= 3; attempt++ {
		err := ptTunnel15Attempt(ctx, cc, k, fx, link, dir)
		if err == nil {
			return nil
		}
		var nm *ptNotMeasuredError
		if errors.As(err, &nm) {
			last = err
			continue
		}
		return err
	}
	return fmt.Errorf("not measured after 3 tries: %w", last)
}

func ptTunnel15Attempt(ctx context.Context, cc *CaseContext, k *env.KDC, fx *tlsFixtures, link, dir string) error {
	var tlsConf *tls.Config
	if link == "tls13" {
		tlsConf = ptNewTLS13Server(fx)
	}
	var payload = []byte("PT-T15-" + strings.ToUpper(dir) + "-0123456789ABCDEF")
	ready := make(chan struct{})
	type farResult struct {
		data     []byte
		endErr   error
		at       time.Time
		script   string
		timedOut bool
	}
	farCh := make(chan farResult, 1)
	resetCh := make(chan time.Time, 1)
	srv, err := ptStartServer(tlsConf, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			if dir == "client-aborts" {
				farCh <- farResult{script: fmt.Sprintf("read CONNECT: %v", err)}
			}
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			pc.srv.AddErr("write 200: %v", err)
			return
		}
		if dir == "far-aborts" {
			select {
			case <-ready:
			case <-time.After(3 * time.Second):
				pc.srv.AddErr("client did not become ready")
				return
			}
			if _, err := pc.conn.Write(payload); err != nil {
				pc.srv.AddErr("write tunnel payload: %v", err)
				return
			}
			if err := ptWaitFarProxyReceived(pc, 3*time.Second); err != nil {
				pc.srv.AddErr("proxy did not receive far-side payload: %v", err)
				return
			}
			at := time.Now()
			pc.Reset()
			resetCh <- at
			return
		}
		stream := ptStartStream(br)
		data, rerr, at, timedOut := stream.Wait(7 * time.Second)
		farCh <- farResult{data: data, endErr: rerr, at: at, timedOut: timedOut}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	flags := []string{"-connect-ports", "443", "-idle-timeout", "30s"}
	if link == "tls13" {
		flags = append(flags, "-upstream-tls", "-upstream-ca", fx.caFile)
	}
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	resp, br, err := ptOpenTunnel(conn, "example.com:443")
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	if dir == "far-aborts" {
		stream := ptStartStream(br)
		close(ready)
		data, rerr, at, timedOut := stream.Wait(6 * time.Second)
		if timedOut {
			return fmt.Errorf("client connection stayed open 6s after far side reset; got bytes %s", rawSnippet(data, 128))
		}
		if err := ptPayloadEvidence("client after far-side reset", data, payload); err != nil {
			return err
		}
		if errors.Is(rerr, io.EOF) {
			return fmt.Errorf("client saw an ordinary end (FIN/EOF) instead of a reset (ECONNRESET) after the far side reset; got %d of %d bytes %s",
				len(data), len(payload), rawSnippet(data, 128))
		}
		if !ptIsReset(rerr) {
			return fmt.Errorf("client connection ended with %v, want ECONNRESET (reset) after far side reset; got %s", rerr, rawSnippet(data, 128))
		}
		var rAt time.Time
		select {
		case rAt = <-resetCh:
		case <-time.After(time.Second):
			if errs := srv.Errors(); len(errs) > 0 {
				return ptNotMeasured("far side script: %s", strings.Join(errs, "; "))
			}
			return ptNotMeasured("far side recorded no reset time before the client reset")
		}
		if rAt.IsZero() {
			return ptNotMeasured("far side recorded no reset time before the client reset")
		}
		if at.Sub(rAt) > ptF+ptTol {
			return fmt.Errorf("client reset came %s after far-side reset, want at once or within F=5s", at.Sub(rAt).Round(time.Millisecond))
		}
		if errs := srv.Errors(); len(errs) > 0 {
			return ptNotMeasured("far side script: %s", strings.Join(errs, "; "))
		}
		return nil
	}
	// Client aborts: far side reads all the time.
	if _, err := conn.Write(payload); err != nil {
		return ptNotMeasured("write client payload: %v", err)
	}
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return errors.New("client has no local TCP address")
	}
	if err := ptWaitProxyReceived(conn, ptAddrPort(p.Addr), local.Port, 3*time.Second); err != nil {
		return ptNotMeasured("proxy did not receive client payload: %v", err)
	}
	abortAt := time.Now()
	closeRuleReset(conn)
	var res farResult
	select {
	case res = <-farCh:
	case <-time.After(8 * time.Second):
		return ptNotMeasured("far side did not observe an end after the client reset")
	}
	if res.timedOut {
		return ptNotMeasured("far side stayed open after the client reset")
	}
	if res.script != "" {
		return ptNotMeasured("far side script: %s", res.script)
	}
	if err := ptPayloadEvidence("far side after client reset", res.data, payload); err != nil {
		return err
	}
	if errors.Is(res.endErr, io.EOF) {
		return fmt.Errorf("far side saw an ordinary end (FIN/EOF) instead of a reset (ECONNRESET) after the client reset; got %d of %d bytes",
			len(res.data), len(payload))
	}
	if !ptIsReset(res.endErr) {
		return fmt.Errorf("far side connection ended with %v, want ECONNRESET (reset) after client reset", res.endErr)
	}
	if res.at.IsZero() {
		return ptNotMeasured("far side recorded no reset time")
	}
	if res.at.Sub(abortAt) > ptF+ptTol {
		return fmt.Errorf("far side reset came %s after client reset, want at once or within F=5s", res.at.Sub(abortAt).Round(time.Millisecond))
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return ptNotMeasured("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

func ptTunnel15NormalEndSub(ctx context.Context, cc *CaseContext, k *env.KDC, fx *tlsFixtures, link string) error {
	var tlsConf *tls.Config
	if link == "tls13" {
		tlsConf = ptNewTLS13Server(fx)
	}
	payload := []byte("PT-T15-NORMAL-END-PAYLOAD")
	trigger := make(chan struct{})
	srv, err := ptStartServer(tlsConf, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			pc.srv.AddErr("write 200: %v", err)
			return
		}
		if _, err := pc.conn.Write(payload); err != nil {
			pc.srv.AddErr("write payload: %v", err)
			return
		}
		if err := pc.CloseWrite(); err != nil {
			pc.srv.AddErr("close write: %v", err)
			return
		}
		select {
		case <-trigger:
		case <-time.After(3 * time.Second):
			pc.srv.AddErr("client did not trigger abort after normal end")
			return
		}
		pc.Reset()
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	flags := []string{"-connect-ports", "443", "-idle-timeout", "30s"}
	if link == "tls13" {
		flags = append(flags, "-upstream-tls", "-upstream-ca", fx.caFile)
	}
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	resp, br, err := ptOpenTunnel(conn, "example.com:443")
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	stream := ptStartStream(br)
	data, rerr, _, timedOut := stream.Wait(4 * time.Second)
	if timedOut {
		return errors.New("client did not receive the passed-on normal end within 4s")
	}
	if !bytes.Equal(data, payload) || !errors.Is(rerr, io.EOF) {
		return fmt.Errorf("before the cut the client must read the payload %s and an ordinary end; got %s with %v",
			rawSnippet(payload, 128), rawSnippet(data, 128), rerr)
	}
	// The peer's normal end was passed on before the cut. Undecided lets the
	// living program show the reset as a later error, a wire RST, or nothing.
	close(trigger)
	time.Sleep(300 * time.Millisecond)
	_ = conn.SetDeadline(time.Now().Add(700 * time.Millisecond))
	_, _ = conn.Write([]byte("X"))
	buf := make([]byte, 1)
	_, _ = conn.Read(buf)
	_ = conn.SetDeadline(time.Time{})
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ---------------------------------------------------------------------------
// FEAT-RULE-41 / TUNNEL-16 (T1): T ends an open tunnel with a reset, a side
// that takes nothing is reset by T + 5 s, and bytes that found no room at T
// are never delivered later.

func ptTunnel16Env(ctx context.Context, cc *CaseContext, run func(*env.KDC, *tlsFixtures) error) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newTLSFixtures()
	if err != nil {
		return err
	}
	return run(k, fx)
}

func runPtRuleTunnel16Idle(ctx context.Context, cc *CaseContext) error {
	return ptTunnel16Env(ctx, cc, func(k *env.KDC, fx *tlsFixtures) error {
		var failures []error
		for _, link := range []string{"plain", "tls13"} {
			if err := ptTunnel16IdleSub(ctx, cc, k, fx, link); err != nil {
				failures = append(failures, fmt.Errorf("idle-silence/%s: %w", link, err))
			}
		}
		return errors.Join(failures...)
	})
}

func runPtRuleTunnel16Progress(ctx context.Context, cc *CaseContext) error {
	return ptTunnel16Env(ctx, cc, func(k *env.KDC, fx *tlsFixtures) error {
		var failures []error
		for _, dir := range []string{"far", "client"} {
			if err := ptTunnel16ProgressSub(ctx, cc, k, dir); err != nil {
				failures = append(failures, fmt.Errorf("progress-keeps-idle/%s: %w", dir, err))
			}
		}
		return errors.Join(failures...)
	})
}

func runPtRuleTunnel16Blocked(ctx context.Context, cc *CaseContext) error {
	return ptTunnel16Env(ctx, cc, func(k *env.KDC, fx *tlsFixtures) error {
		var failures []error
		if err := ptTunnel16TakesNothingSub(ctx, cc, k, "client"); err != nil {
			failures = append(failures, fmt.Errorf("takes-nothing/client: %w", err))
		}
		if err := ptTunnel16TakesNothingSub(ctx, cc, k, "far"); err != nil {
			failures = append(failures, fmt.Errorf("takes-nothing/far: %w", err))
		}
		return errors.Join(failures...)
	})
}

func runPtRuleTunnel16Discard(ctx context.Context, cc *CaseContext) error {
	return ptTunnel16Env(ctx, cc, func(k *env.KDC, fx *tlsFixtures) error {
		if err := ptTunnel16DiscardSub(ctx, cc, k); err != nil {
			return fmt.Errorf("discard-at-T: %w", err)
		}
		return nil
	})
}

func ptTunnel16IdleSub(ctx context.Context, cc *CaseContext, k *env.KDC, fx *tlsFixtures, link string) error {
	var tlsConf *tls.Config
	if link == "tls13" {
		tlsConf = ptNewTLS13Server(fx)
	}
	type farResult struct {
		err      error
		at       time.Time
		timedOut bool
	}
	farCh := make(chan farResult, 1)
	srv, err := ptStartServer(tlsConf, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			pc.srv.AddErr("write 200: %v", err)
			return
		}
		stream := ptStartStream(br)
		_, rerr, at, timedOut := stream.Wait(11 * time.Second)
		farCh <- farResult{err: rerr, at: at, timedOut: timedOut}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	const T = 2 * time.Second
	flags := []string{"-connect-ports", "443", "-idle-timeout", T.String()}
	if link == "tls13" {
		flags = append(flags, "-upstream-tls", "-upstream-ca", fx.caFile)
	}
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	resp, br, err := ptOpenTunnel(conn, "example.com:443")
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	commitAt := time.Now()
	stream := ptStartStream(br)
	data, rerr, at, timedOut := stream.Wait(T + ptF + 2*time.Second)
	if timedOut {
		return fmt.Errorf("client stayed open after idle timeout T=2s (waited T+F+2s); got %d bytes", len(data))
	}
	if len(data) != 0 {
		return fmt.Errorf("client received unexpected tunnel bytes %s", rawSnippet(data, 128))
	}
	if errors.Is(rerr, io.EOF) {
		return errors.New("client saw an ordinary end (FIN/EOF) instead of a reset at -idle-timeout")
	}
	if !ptIsReset(rerr) {
		return fmt.Errorf("client connection ended with %v, want ECONNRESET at -idle-timeout", rerr)
	}
	if at.Sub(commitAt) < T-ptTol {
		return fmt.Errorf("tunnel closed %s after commit with -idle-timeout 2s, before T-tolerance", at.Sub(commitAt).Round(time.Millisecond))
	}
	if at.Sub(commitAt) > T+ptF+ptTol {
		return fmt.Errorf("client reset came %s after commit, want no later than T+F=7s", at.Sub(commitAt).Round(time.Millisecond))
	}
	wait := time.Until(commitAt.Add(T + ptF + ptTol + 2*time.Second))
	if wait < time.Second {
		wait = time.Second
	}
	select {
	case res := <-farCh:
		if res.timedOut || res.at.IsZero() {
			return ptNotMeasured("far side did not observe a reset within its T+F+1s deadline")
		}
		if errors.Is(res.err, io.EOF) {
			return errors.New("far side saw an ordinary end (FIN/EOF) instead of a reset at -idle-timeout")
		}
		if !ptIsReset(res.err) {
			return fmt.Errorf("far side connection ended with %v, want ECONNRESET at -idle-timeout", res.err)
		}
		if res.at.Sub(commitAt) < T-ptTol {
			return fmt.Errorf("far side closed %s after commit with -idle-timeout 2s, before T-tolerance", res.at.Sub(commitAt).Round(time.Millisecond))
		}
		if res.at.Sub(commitAt) > T+ptF+ptTol {
			return fmt.Errorf("far side reset came %s after commit, want no later than T+F+1s", res.at.Sub(commitAt).Round(time.Millisecond))
		}
	case <-time.After(wait):
		return fmt.Errorf("far side did not observe a reset by its own T+F+1s deadline")
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

func ptTunnel16ProgressSub(ctx context.Context, cc *CaseContext, k *env.KDC, dir string) error {
	const T = 2 * time.Second
	type farResult struct {
		data     []byte
		err      error
		at       time.Time
		timedOut bool
	}
	farCh := make(chan farResult, 1)
	gotCh := make(chan time.Time, 1)
	chunk := "far->client "
	if dir == "client" {
		chunk = "client->far "
	}
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			pc.srv.AddErr("write 200: %v", err)
			return
		}
		if dir == "far" {
			for i := 0; i < 7; i++ {
				if _, err := io.WriteString(pc.conn, "far->client "); err != nil {
					pc.srv.AddErr("far progress write: %v", err)
					return
				}
				time.Sleep(600 * time.Millisecond)
			}
			stream := ptStartStream(br)
			_, rerr, at, timedOut := stream.Wait(T + ptF + 4*time.Second)
			farCh <- farResult{err: rerr, at: at, timedOut: timedOut}
			return
		}
		stream := ptStartStream(br)
		data, ok := stream.WaitLen(7*len(chunk), T+ptF+4*time.Second)
		gotCh <- time.Now()
		if !ok {
			farCh <- farResult{data: data, err: errors.New("far side did not receive all upload progress"), at: time.Now()}
			return
		}
		data, rerr, at, timedOut := stream.Wait(16 * time.Second)
		farCh <- farResult{data: data, err: rerr, at: at, timedOut: timedOut}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-idle-timeout", T.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	resp, br, err := ptOpenTunnel(conn, "example.com:443")
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	commitAt := time.Now()
	_ = commitAt
	lastSend := time.Now()
	lastProgress := time.Now()
	if dir == "far" {
		lastRead := time.Now()
		for i := 0; i < 7; i++ {
			lastSend = time.Now()
			got := make([]byte, len(chunk))
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.ReadFull(br, got); err != nil {
				return fmt.Errorf("far->client progress: connection ended while progress continued (byte %d, after %s): %w",
					i, time.Since(lastSend).Round(time.Millisecond), err)
			}
			if string(got) != chunk {
				return fmt.Errorf("far->client progress byte %d: got %q, want %q", i, string(got), chunk)
			}
			lastRead = time.Now()
			time.Sleep(600 * time.Millisecond)
		}
		lastProgress = lastRead
		_ = conn.SetReadDeadline(time.Now().Add(lastProgress.Add(T+ptF+ptTol).Sub(time.Now()) + 2*time.Second))
		rerr := waitOneReadErr(br)
		endAt := time.Now()
		if errors.Is(rerr, io.EOF) {
			return errors.New("far->client progress: ordinary end instead of reset after progress stopped")
		}
		if !ptIsReset(rerr) {
			return fmt.Errorf("far->client progress: ended with %v, want ECONNRESET after T", rerr)
		}
		if endAt.Before(lastSend.Add(T - ptTol)) {
			return fmt.Errorf("far->client progress: tunnel closed %s after last progress with T=2s, before T-tolerance",
				endAt.Sub(lastSend).Round(time.Millisecond))
		}
		if endAt.After(lastProgress.Add(T + ptF + ptTol)) {
			return fmt.Errorf("far->client progress: client reset %s after last progress, want no later than T+F+1s",
				endAt.Sub(lastProgress).Round(time.Millisecond))
		}
		wait := time.Until(lastProgress.Add(T + ptF + ptTol + 2*time.Second))
		if wait < time.Second {
			wait = time.Second
		}
		select {
		case res := <-farCh:
			if res.timedOut || res.at.IsZero() {
				return ptNotMeasured("far->client progress: far side did not end within its own deadline")
			}
			if !ptIsReset(res.err) {
				return fmt.Errorf("far->client progress: far side ended with %v, want reset", res.err)
			}
			if res.at.Sub(lastRead) < T-ptTol {
				return fmt.Errorf("far->client progress: far side closed %s after last progress, before T-tolerance",
					res.at.Sub(lastRead).Round(time.Millisecond))
			}
			if res.at.Sub(lastRead) > T+ptF+ptTol {
				return fmt.Errorf("far->client progress: far side reset %s after last progress, want no later than T+F+1s",
					res.at.Sub(lastRead).Round(time.Millisecond))
			}
		case <-time.After(wait):
			return fmt.Errorf("far->client progress: far side did not end by its own T+F+1s deadline")
		}
		if errs := srv.Errors(); len(errs) > 0 {
			return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
		}
		return nil
	}
	for i := 0; i < 7; i++ {
		lastSend = time.Now()
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(conn, chunk); err != nil {
			return fmt.Errorf("client->far progress write %d: %w", i, err)
		}
		time.Sleep(600 * time.Millisecond)
	}
	var farReadAt time.Time
	select {
	case farReadAt = <-gotCh:
	case <-time.After(T + ptF + 4*time.Second):
		return ptNotMeasured("client->far progress: far side did not receive all upload progress")
	}
	lastProgress = farReadAt
	_ = conn.SetReadDeadline(time.Now().Add(lastProgress.Add(T+ptF+ptTol).Sub(time.Now()) + 2*time.Second))
	rerr := waitOneReadErr(br)
	endAt := time.Now()
	if errors.Is(rerr, io.EOF) {
		return errors.New("client->far progress: ordinary end instead of reset after progress stopped")
	}
	if !ptIsReset(rerr) {
		return fmt.Errorf("client->far progress: ended with %v, want ECONNRESET after T", rerr)
	}
	if endAt.Before(lastSend.Add(T - ptTol)) {
		return fmt.Errorf("client->far progress: tunnel closed %s after last progress with T=2s, before T-tolerance",
			endAt.Sub(lastSend).Round(time.Millisecond))
	}
	if endAt.After(lastProgress.Add(T + ptF + ptTol)) {
		return fmt.Errorf("client->far progress: client reset %s after last progress, want no later than T+F+1s",
			endAt.Sub(lastProgress).Round(time.Millisecond))
	}
	wait := time.Until(lastProgress.Add(T + ptF + ptTol + 2*time.Second))
	if wait < time.Second {
		wait = time.Second
	}
	select {
	case res := <-farCh:
		if res.timedOut || res.at.IsZero() {
			return ptNotMeasured("client->far progress: far side did not end within its own deadline")
		}
		if !bytes.Equal(res.data, bytes.Repeat([]byte(chunk), 7)) {
			return fmt.Errorf("client->far progress: far side received %q, want 7 copies of %q", string(res.data), chunk)
		}
		if !ptIsReset(res.err) {
			return fmt.Errorf("client->far progress: far side ended with %v, want reset", res.err)
		}
		if res.at.Before(lastSend.Add(T - ptTol)) {
			return fmt.Errorf("client->far progress: far side closed %s after last progress, before T-tolerance",
				res.at.Sub(lastSend).Round(time.Millisecond))
		}
		if res.at.After(lastProgress.Add(T + ptF + ptTol)) {
			return fmt.Errorf("client->far progress: far side reset %s after last progress, want no later than T+F+1s",
				res.at.Sub(lastProgress).Round(time.Millisecond))
		}
	case <-time.After(wait):
		return fmt.Errorf("client->far progress: far side did not end by its own T+F+1s deadline")
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

func ptTunnel16TakesNothingSub(ctx context.Context, cc *CaseContext, k *env.KDC, side string) error {
	const T = 2 * time.Second
	type endResult struct {
		err error
		at  time.Time
	}
	type watchResult struct {
		at  time.Time
		err error
	}
	var upRead, downWritten atomic.Int64
	farEnd := make(chan endResult, 1)
	farResetCh := make(chan time.Time, 1)
	farReady := make(chan *ptConn, 1)
	filler := bytes.Repeat([]byte("A"), 64<<10)
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		if side == "far" {
			_ = pc.raw.SetReadBuffer(4096)
		}
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			pc.srv.AddErr("write 200: %v", err)
			return
		}
		if side == "far" {
			farReady <- pc
		} else {
			go func() {
				buf := make([]byte, 4096)
				for {
					n, rerr := br.Read(buf)
					if n > 0 {
						upRead.Add(int64(n))
					}
					if rerr != nil {
						return
					}
				}
			}()
		}
		for {
			n, werr := pc.conn.Write(filler)
			if n > 0 {
				downWritten.Add(int64(n))
			}
			if werr != nil {
				at := time.Now()
				if ptIsReset(werr) || errors.Is(werr, syscall.EPIPE) {
					select {
					case farResetCh <- at:
					default:
					}
				}
				farEnd <- endResult{err: werr, at: at}
				return
			}
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-idle-timeout", T.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	if side == "client" {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(4096)
		}
	}
	resp, br, err := ptOpenTunnel(conn, "example.com:443")
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	commitAt := time.Now()
	proxyPort := ptAddrPort(p.Addr)
	clientLocal, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return errors.New("client has no local TCP address")
	}
	if side == "client" {
		upStop := make(chan struct{})
		var wg sync.WaitGroup
		resetCh := make(chan time.Time, 1)
		var upSent atomic.Int64
		wg.Go(func() {
			for {
				select {
				case <-upStop:
					return
				default:
				}
				_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
				n, werr := conn.Write([]byte("reverse-progress"))
				if n > 0 {
					upSent.Add(int64(n))
				}
				if werr != nil {
					if ptIsReset(werr) || errors.Is(werr, syscall.EPIPE) {
						select {
						case resetCh <- time.Now():
						default:
						}
					}
					if !isRuleTimeout(werr) {
						return
					}
					continue
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
		watchCh := make(chan watchResult, 1)
		go func() {
			at, werr := ptWaitSocketReset(conn, T+ptF+3*time.Second, resetCh)
			watchCh <- watchResult{at: at, err: werr}
		}()
		prevA, prevTx := -1, -1
		stableSince := time.Now()
		blocked := false
		var blockedAt time.Time
		initialUp := int64(-1)
		var wr watchResult
		haveReset := false
		for !blocked && !haveReset {
			select {
			case wr = <-watchCh:
				haveReset = true
				continue
			default:
			}
			a, aerr := ptFIONREAD(conn)
			if aerr != nil {
				close(upStop)
				wg.Wait()
				return fmt.Errorf("invalid run: reading client receive queue: %w", aerr)
			}
			tx, terr := ptRequiredTCPTxQueue(proxyPort, clientLocal.Port)
			if terr != nil {
				close(upStop)
				wg.Wait()
				return fmt.Errorf("invalid run: reading proxy send queue to client: %w", terr)
			}
			up := upRead.Load()
			if initialUp < 0 {
				initialUp = up
			}
			if a != prevA || tx != prevTx {
				prevA, prevTx = a, tx
				stableSince = time.Now()
			} else if (a+tx) > 0 && time.Since(stableSince) >= 150*time.Millisecond && up > initialUp && downWritten.Load() > 0 {
				blocked = true
				blockedAt = time.Now()
				break
			}
			if time.Since(commitAt) > T+ptF+3*time.Second {
				close(upStop)
				wg.Wait()
				return fmt.Errorf("invalid run: blocked write was not shown stable within 3s of the T+F deadline (client queue %d, proxy send queue %d, reverse bytes read %d)",
					a, tx, up)
			}
			time.Sleep(20 * time.Millisecond)
		}
		if haveReset {
			close(upStop)
			wg.Wait()
			if wr.err != nil {
				return fmt.Errorf("client that takes nothing: %w", wr.err)
			}
			if wr.at.Sub(commitAt) < T-ptTol {
				return fmt.Errorf("client blocked write was cut after only %s, before T-tolerance (T=2s)", wr.at.Sub(commitAt).Round(time.Millisecond))
			}
			return fmt.Errorf("client connection was reset before the blocked write could be shown stable (at %s)", wr.at.Sub(commitAt).Round(time.Millisecond))
		}
		deadline := blockedAt.Add(T + ptF + ptTol + 2*time.Second)
		select {
		case wr = <-watchCh:
		case <-time.After(time.Until(deadline)):
			close(upStop)
			wg.Wait()
			return fmt.Errorf("client that takes nothing was not reset by its own T+F+1s deadline")
		}
		close(upStop)
		wg.Wait()
		if wr.err != nil {
			return fmt.Errorf("client that takes nothing: %w", wr.err)
		}
		if wr.at.Sub(commitAt) < T-ptTol {
			return fmt.Errorf("client blocked write was cut after only %s, before T-tolerance (T=2s)", wr.at.Sub(commitAt).Round(time.Millisecond))
		}
		if wr.at.After(blockedAt.Add(T + ptF + ptTol)) {
			return fmt.Errorf("client reset came %s after the write was shown blocked, want no later than T+F+1s",
				wr.at.Sub(blockedAt).Round(time.Millisecond))
		}
		if upSent.Load() == 0 || upRead.Load() <= initialUp {
			return fmt.Errorf("invalid run: reverse traffic did not make progress while the client write was blocked (sent %d, read %d)",
				upSent.Load(), upRead.Load())
		}
		var ferr endResult
		fwait := time.Until(blockedAt.Add(T + ptF + ptTol + 2*time.Second))
		if fwait < time.Second {
			fwait = time.Second
		}
		select {
		case ferr = <-farEnd:
		case <-time.After(fwait):
			return errors.New("far side sender did not end after the cut")
		}
		if ferr.err == nil {
			return errors.New("far side sender ended without an error")
		}
		if errors.Is(ferr.err, io.EOF) {
			return errors.New("far side sender saw an ordinary end (EOF) instead of reset/EPIPE after cut")
		}
		if !ptIsReset(ferr.err) && !errors.Is(ferr.err, syscall.EPIPE) {
			return fmt.Errorf("far side sender ended with %v, want reset/EPIPE after cut", ferr.err)
		}
		if ferr.at.Sub(commitAt) < T-ptTol {
			return fmt.Errorf("far side sender was cut after only %s, before T-tolerance", ferr.at.Sub(commitAt).Round(time.Millisecond))
		}
		if ferr.at.After(blockedAt.Add(T + ptF + ptTol)) {
			return fmt.Errorf("far side sender ended %s after the write was shown blocked, want no later than T+F+1s",
				ferr.at.Sub(blockedAt).Round(time.Millisecond))
		}
		if errs := srv.Errors(); len(errs) > 0 {
			return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
		}
		return nil
	}
	// Far side takes nothing: the client uploads while reading reverse traffic.
	var pc *ptConn
	select {
	case pc = <-farReady:
	case <-time.After(3 * time.Second):
		return errors.New("far side connection did not become ready")
	}
	farRaw := pc.raw
	farRemote, ok := farRaw.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return errors.New("far side has no proxy address")
	}
	farLocal, ok := farRaw.LocalAddr().(*net.TCPAddr)
	if !ok {
		return errors.New("far side has no local address")
	}
	upStop := make(chan struct{})
	var wg sync.WaitGroup
	var upSent atomic.Int64
	writerErrCh := make(chan endResult, 1)
	wg.Go(func() {
		chunk := bytes.Repeat([]byte("U"), 32<<10)
		for {
			select {
			case <-upStop:
				return
			default:
			}
			_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
			n, werr := conn.Write(chunk)
			if n > 0 {
				upSent.Add(int64(n))
			}
			if werr != nil && !isRuleTimeout(werr) {
				writerErrCh <- endResult{err: werr, at: time.Now()}
				return
			}
		}
	})
	var clientRead atomic.Int64
	clientEndCh := make(chan endResult, 1)
	wg.Go(func() {
		buf := make([]byte, 32<<10)
		for {
			n, rerr := br.Read(buf)
			if n > 0 {
				clientRead.Add(int64(n))
			}
			if rerr != nil {
				clientEndCh <- endResult{err: rerr, at: time.Now()}
				return
			}
		}
	})
	watchCh := make(chan watchResult, 1)
	go func() {
		at, werr := ptWaitSocketReset(farRaw, T+ptF+3*time.Second, farResetCh)
		watchCh <- watchResult{at: at, err: werr}
	}()
	prevTx := -1
	stableSince := time.Now()
	blocked := false
	var blockedAt time.Time
	initialDown := clientRead.Load()
	var clientEnd endResult
	haveClientEnd := false
	var wr watchResult
	haveFarReset := false
	for !blocked && !haveFarReset && !haveClientEnd {
		select {
		case wr = <-watchCh:
			haveFarReset = true
			continue
		default:
		}
		select {
		case clientEnd = <-clientEndCh:
			haveClientEnd = true
			continue
		default:
		}
		tx, terr := ptRequiredTCPTxQueue(farRemote.Port, farLocal.Port)
		if terr != nil {
			close(upStop)
			_ = conn.Close()
			wg.Wait()
			return fmt.Errorf("invalid run: reading proxy send queue to far side: %w", terr)
		}
		down := clientRead.Load()
		if tx != prevTx {
			prevTx = tx
			stableSince = time.Now()
		} else if tx > 0 && time.Since(stableSince) >= 150*time.Millisecond && down > initialDown && upSent.Load() > 0 && downWritten.Load() > 0 {
			blocked = true
			blockedAt = time.Now()
			break
		}
		if time.Since(commitAt) > T+ptF+3*time.Second {
			close(upStop)
			_ = conn.Close()
			wg.Wait()
			return fmt.Errorf("invalid run: blocked write to far side was not shown stable within 3s of the T+F deadline (proxy send queue %d, reverse bytes read %d)",
				tx, down)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !blocked {
		close(upStop)
		_ = conn.Close()
		wg.Wait()
		select {
		case we := <-writerErrCh:
			if ptIsReset(we.err) || errors.Is(we.err, syscall.EPIPE) {
				if we.at.Sub(commitAt) < T-ptTol {
					return fmt.Errorf("far-side blocked write was cut after only %s, before T-tolerance (T=2s)",
						we.at.Sub(commitAt).Round(time.Millisecond))
				}
			}
		default:
		}
		if haveClientEnd {
			if clientEnd.err == nil {
				return errors.New("client connection ended without error")
			}
			if errors.Is(clientEnd.err, io.EOF) {
				return fmt.Errorf("client saw an ordinary end (EOF) instead of reset after cut")
			}
			if clientEnd.at.Sub(commitAt) < T-ptTol {
				return fmt.Errorf("far-side blocked write was cut after only %s, before T-tolerance (T=2s)",
					clientEnd.at.Sub(commitAt).Round(time.Millisecond))
			}
		}
		if haveFarReset {
			if wr.err != nil {
				return fmt.Errorf("far side that takes nothing: %w", wr.err)
			}
			if wr.at.Sub(commitAt) < T-ptTol {
				return fmt.Errorf("far-side blocked write was cut after only %s, before T-tolerance (T=2s)",
					wr.at.Sub(commitAt).Round(time.Millisecond))
			}
		}
		return errors.New("connection ended before the blocked write could be shown stable")
	}
	deadline := blockedAt.Add(T + ptF + ptTol + 2*time.Second)
	if !haveClientEnd {
		select {
		case clientEnd = <-clientEndCh:
			haveClientEnd = true
		case <-time.After(time.Until(deadline)):
			close(upStop)
			_ = conn.Close()
			wg.Wait()
			return errors.New("client connection did not end by its own T+F+1s deadline")
		}
	}
	var clientReset endResult
	haveClientReset := false
	haveClientEOF := false
	if ptIsReset(clientEnd.err) {
		clientReset, haveClientReset = clientEnd, true
	} else if errors.Is(clientEnd.err, io.EOF) {
		haveClientEOF = true
	}
	for !haveClientReset && time.Now().Before(deadline) {
		select {
		case ce := <-clientEndCh:
			_ = ce
		case we := <-writerErrCh:
			if ptIsReset(we.err) || errors.Is(we.err, syscall.EPIPE) || errors.Is(we.err, syscall.ECONNABORTED) {
				clientReset, haveClientReset = we, true
			}
		case <-time.After(time.Until(deadline)):
		}
		if haveClientEOF && !haveClientReset {
			select {
			case we := <-writerErrCh:
				if ptIsReset(we.err) || errors.Is(we.err, syscall.EPIPE) || errors.Is(we.err, syscall.ECONNABORTED) {
					clientReset, haveClientReset = we, true
				}
			case <-time.After(300 * time.Millisecond):
			}
			break
		}
	}
	if !haveClientReset {
		close(upStop)
		_ = conn.Close()
		wg.Wait()
		if haveClientEOF {
			return errors.New("client saw an ordinary end (EOF) instead of a reset after the far-side cut")
		}
		return errors.New("client connection did not end by its own T+F+1s deadline")
	}
	clientEnd = clientReset
	haveClientEnd = true
	if !haveFarReset {
		select {
		case wr = <-watchCh:
			haveFarReset = true
		case <-time.After(time.Until(deadline)):
			close(upStop)
			_ = conn.Close()
			wg.Wait()
			return errors.New("far side that takes nothing was not reset by its own T+F+1s deadline")
		}
	}
	close(upStop)
	_ = conn.Close()
	wg.Wait()
	if clientEnd.err == nil {
		return errors.New("client connection ended without error")
	}
	if errors.Is(clientEnd.err, io.EOF) {
		return fmt.Errorf("client saw an ordinary end (EOF) instead of a reset after the far-side cut")
	}
	if !ptIsReset(clientEnd.err) {
		return fmt.Errorf("client connection ended with %v, want ECONNRESET after far-side cut", clientEnd.err)
	}
	if clientEnd.at.Sub(commitAt) < T-ptTol {
		return fmt.Errorf("far-side blocked write was cut after only %s, before T-tolerance (T=2s)",
			clientEnd.at.Sub(commitAt).Round(time.Millisecond))
	}
	if clientEnd.at.After(blockedAt.Add(T + ptF + ptTol)) {
		return fmt.Errorf("client reset came %s after the blocked write was shown stable, want no later than T+F+1s",
			clientEnd.at.Sub(blockedAt).Round(time.Millisecond))
	}
	if wr.err != nil {
		return fmt.Errorf("far side that takes nothing: %w", wr.err)
	}
	if wr.at.Sub(commitAt) < T-ptTol {
		return fmt.Errorf("far-side blocked write was cut after only %s, before T-tolerance (T=2s)",
			wr.at.Sub(commitAt).Round(time.Millisecond))
	}
	if wr.at.After(blockedAt.Add(T + ptF + ptTol)) {
		return fmt.Errorf("far side reset came %s after the blocked write was shown stable, want no later than T+F+1s",
			wr.at.Sub(blockedAt).Round(time.Millisecond))
	}
	var ferr endResult
	fwait := time.Until(blockedAt.Add(T + ptF + ptTol + 2*time.Second))
	if fwait < time.Second {
		fwait = time.Second
	}
	select {
	case ferr = <-farEnd:
	case <-time.After(fwait):
		return errors.New("far side writer did not end after the cut")
	}
	if ferr.err == nil {
		return errors.New("far side writer ended without error")
	}
	if errors.Is(ferr.err, io.EOF) {
		return errors.New("far side writer saw an ordinary end (EOF) instead of reset/EPIPE")
	}
	if !ptIsReset(ferr.err) && !errors.Is(ferr.err, syscall.EPIPE) {
		return fmt.Errorf("far side writer ended with %v, want reset/EPIPE", ferr.err)
	}
	if upSent.Load() == 0 || clientRead.Load() <= initialDown {
		return fmt.Errorf("invalid run: reverse traffic did not make progress while the far-side write was blocked (sent %d, client read %d)",
			upSent.Load(), clientRead.Load())
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

func ptTunnel16DiscardSub(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	const T = 2 * time.Second
	marker := []byte("PT-T16-DISCARD-MARKER-NEVER-LATER")
	saturated := make(chan struct{}, 1)
	sendMarker := make(chan struct{})
	stopFar := make(chan struct{})
	markerCh := make(chan error, 1)
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		_ = pc.raw.SetReadBuffer(4096)
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			pc.srv.AddErr("write 200: %v", err)
			return
		}
		chunk := bytes.Repeat([]byte("B"), 32<<10)
	loop:
		for i := 0; i < 1024; i++ {
			select {
			case <-stopFar:
				return
			default:
			}
			_ = pc.raw.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_, werr := pc.conn.Write(chunk)
			if werr != nil {
				if isRuleTimeout(werr) {
					break loop
				}
				markerCh <- fmt.Errorf("filler write failed: %w", werr)
				return
			}
		}
		select {
		case saturated <- struct{}{}:
		default:
		}
		select {
		case <-sendMarker:
		case <-stopFar:
			return
		}
		_ = pc.raw.SetWriteDeadline(time.Now().Add(T + ptF + 2*time.Second))
		_, merr := pc.conn.Write(marker)
		markerCh <- merr
		select {
		case <-stopFar:
		case <-time.After(T + ptF + 2*time.Second):
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-idle-timeout", T.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	resp, br, err := ptOpenTunnel(conn, "example.com:443")
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	commitAt := time.Now()
	upStop := make(chan struct{})
	var wg sync.WaitGroup
	type writeEnd struct {
		at  time.Time
		err error
	}
	writeResetCh := make(chan writeEnd, 1)
	wg.Go(func() {
		chunk := bytes.Repeat([]byte("U"), 32<<10)
		for {
			select {
			case <-upStop:
				return
			default:
			}
			_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			if _, err := conn.Write(chunk); err != nil && !isRuleTimeout(err) {
				writeResetCh <- writeEnd{at: time.Now(), err: err}
				return
			}
		}
	})
	select {
	case <-saturated:
	case <-time.After(4 * time.Second):
		close(upStop)
		_ = conn.Close()
		wg.Wait()
		return fmt.Errorf("invalid run: far side stream did not saturate the tunnel buffers within 4s")
	}
	saturatedAt := time.Now()
	time.Sleep(T + 500*time.Millisecond)
	close(sendMarker)
	time.Sleep(200 * time.Millisecond)
	localAddr, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		close(upStop)
		close(stopFar)
		return errors.New("client has no local TCP address")
	}
	proxyPort := ptAddrPort(p.Addr)
	preAvail, preTx := 0, 0
	prevA, prevT := -1, -1
	stableSince := time.Now()
	stable := false
	for i := 0; i < 100; i++ {
		a, aerr := ptFIONREAD(conn)
		if aerr != nil {
			close(upStop)
			close(stopFar)
			return fmt.Errorf("invalid run: reading client receive queue: %w", aerr)
		}
		tx, terr := ptRequiredTCPTxQueue(proxyPort, localAddr.Port)
		if terr != nil {
			close(upStop)
			close(stopFar)
			return fmt.Errorf("invalid run: reading proxy send queue to client: %w", terr)
		}
		if a == prevA && tx == prevT {
			if time.Since(stableSince) >= 120*time.Millisecond {
				preAvail, preTx = a, tx
				stable = true
				break
			}
		} else {
			prevA, prevT = a, tx
			stableSince = time.Now()
		}
		preAvail, preTx = a, tx
		time.Sleep(20 * time.Millisecond)
	}
	if !stable {
		close(upStop)
		close(stopFar)
		return errors.New("invalid run: transport queues did not settle before room opened")
	}
	preAvail += br.Buffered()
	if preAvail+preTx <= 0 {
		close(upStop)
		close(stopFar)
		return errors.New("invalid run: no bytes were shown passed on before T")
	}
	stream := ptStartStream(br)
	data, rerr, endAt, timedOut := stream.Wait(T + ptF + 2*time.Second)
	total := int64(len(data))
	if errors.Is(rerr, io.EOF) {
		select {
		case we := <-writeResetCh:
			if ptIsReset(we.err) || errors.Is(we.err, syscall.EPIPE) || errors.Is(we.err, syscall.ECONNABORTED) {
				rerr, endAt = we.err, we.at
			}
		case <-time.After(500 * time.Millisecond):
		}
	}
	close(upStop)
	close(stopFar)
	_ = conn.Close()
	wg.Wait()
	if timedOut {
		return fmt.Errorf("client connection stayed open after T and room opened; got %d bytes", len(data))
	}
	if endAt.IsZero() {
		return errors.New("invalid run: no reset time recorded for the client after T")
	}
	if endAt.Sub(commitAt) < T-ptTol {
		return fmt.Errorf("client connection was cut after only %s, before T-tolerance (T=2s)",
			endAt.Sub(commitAt).Round(time.Millisecond))
	}
	if endAt.After(saturatedAt.Add(T + ptF + ptTol)) {
		return fmt.Errorf("client reset came %s after the blocked write was shown, want no later than T+F+1s",
			endAt.Sub(saturatedAt).Round(time.Millisecond))
	}
	var merr error
	select {
	case merr = <-markerCh:
	case <-time.After(2 * time.Second):
		return errors.New("invalid run: marker write result was not reported")
	}
	if merr != nil {
		return fmt.Errorf("invalid run: marker stimulus sent after T was not delivered: %w", merr)
	}
	if bytes.Contains(data, marker) {
		return fmt.Errorf("a byte sent during the final drain after T was delivered later: marker %q appeared after room opened (%d bytes)",
			string(marker), len(data))
	}
	if total > int64(preAvail+preTx) {
		return fmt.Errorf("room that came after T delivered %d bytes, more than the %d bytes passed on before T (client receive queue %d + proxy send queue %d): discarded bytes were passed on later",
			total, preAvail+preTx, preAvail, preTx)
	}
	if errors.Is(rerr, io.EOF) {
		return fmt.Errorf("client saw an ordinary end (FIN/EOF) instead of a reset at T after %d bytes", len(data))
	}
	if !ptIsReset(rerr) {
		return fmt.Errorf("client connection ended with %v, want ECONNRESET at T; got %d bytes", rerr, len(data))
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ---------------------------------------------------------------------------
// FEAT-RULE-42 / TUNNEL-17 (T1, T4): D resets open tunnels and ends the
// process; D = 0 or negative ends it at the signal; an admitted CONNECT before
// SIGTERM that gets its 200 afterwards opens and works until D.

func runPtRuleTunnel17(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var failures []error
	if err := ptTunnel17OpenTunnelDrain(ctx, cc, k); err != nil {
		failures = append(failures, fmt.Errorf("open-tunnel/D=2s: %w", err))
	}
	for _, d := range []string{"0", "-1s"} {
		if err := ptTunnel17ZeroDrain(ctx, cc, k, d); err != nil {
			failures = append(failures, fmt.Errorf("open-tunnel/D=%s: %w", d, err))
		}
	}
	if err := ptTunnel17AdmittedConnect(ctx, cc, k); err != nil {
		failures = append(failures, fmt.Errorf("admitted-CONNECT-before-signal: %w", err))
	}
	return errors.Join(failures...)
}

func ptTunnel17OpenTunnelDrain(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	return ptTunnel17DrainSub(ctx, cc, k, "2s", 2*time.Second, false)
}

func ptTunnel17ZeroDrain(ctx context.Context, cc *CaseContext, k *env.KDC, d string) error {
	return ptTunnel17DrainSub(ctx, cc, k, d, 0, false)
}

func ptTunnel17DrainSub(ctx context.Context, cc *CaseContext, k *env.KDC, dVal string, D time.Duration, admittedBefore bool) error {
	const banner = "PT-T17-ECHO-"
	farEnd := make(chan struct {
		err error
		at  time.Time
	}, 1)
	reqSeen := make(chan struct{}, 1)
	answerNow := make(chan struct{})
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		reqSeen <- struct{}{}
		if admittedBefore {
			select {
			case <-answerNow:
			case <-time.After(3 * time.Second):
				pc.srv.AddErr("test did not release 200")
				return
			}
		}
		if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"+banner); err != nil {
			return
		}
		for {
			buf := make([]byte, 4096)
			n, rerr := br.Read(buf)
			if n > 0 {
				if _, werr := pc.conn.Write(buf[:n]); werr != nil {
					farEnd <- struct {
						err error
						at  time.Time
					}{werr, time.Now()}
					return
				}
			}
			if rerr != nil {
				farEnd <- struct {
					err error
					at  time.Time
				}{rerr, time.Now()}
				return
			}
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-drain-timeout", dVal, "-idle-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := ptWriteConnect(conn, "example.com:443"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	br := bufio.NewReader(conn)
	select {
	case <-reqSeen:
	case <-time.After(3 * time.Second):
		return errors.New("upstream did not receive the CONNECT")
	}
	if admittedBefore {
		// The signal comes before the upstream's 200; the admitted request
		// must still get its 200 afterwards and work until D.
		if err := p.Signal(syscall.SIGTERM); err != nil {
			return fmt.Errorf("signal: %w", err)
		}
		tSignal := time.Now()
		time.Sleep(200 * time.Millisecond)
		close(answerNow)
		resp, err := ReadResponse(br, true)
		if err != nil {
			return fmt.Errorf("admitted CONNECT before SIGTERM: read answer after signal: %w", err)
		}
		if resp.StatusCode != 200 {
			return fmt.Errorf("admitted CONNECT before SIGTERM: want tunnel 200 after signal, got status %d with Proxy-Status %q",
				resp.StatusCode, ruleHeaderJoined(resp.Fields, "Proxy-Status"))
		}
		got := make([]byte, len(banner))
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(br, got); err != nil || string(got) != banner {
			return fmt.Errorf("admitted tunnel banner after 200: got %q err %v, want %q", string(got), err, banner)
		}
		if _, err := io.WriteString(conn, "WORKING-DURING-DRAIN"); err != nil {
			return fmt.Errorf("write during drain: %w", err)
		}
		echo := make([]byte, len("WORKING-DURING-DRAIN"))
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(br, echo); err != nil {
			return fmt.Errorf("admitted tunnel did not work during drain: %w", err)
		}
		if string(echo) != "WORKING-DURING-DRAIN" {
			return fmt.Errorf("admitted tunnel echo %q, want %q", string(echo), "WORKING-DURING-DRAIN")
		}
		// Now wait for the reset at D.
		_ = conn.SetReadDeadline(time.Now().Add(D + ptTol + 2*time.Second))
		cErr := waitOneReadErr(br)
		clientEnd := time.Now()
		if errors.Is(cErr, io.EOF) {
			return fmt.Errorf("admitted tunnel client saw an ordinary end (FIN/EOF) at D=%s instead of a reset", dVal)
		}
		if !ptIsReset(cErr) {
			return fmt.Errorf("admitted tunnel client ended with %v at D=%s, want ECONNRESET", cErr, dVal)
		}
		code, werr := p.Wait(D + 3*time.Second)
		exitAt := time.Now()
		if werr != nil {
			return fmt.Errorf("proxy did not exit at D=%s: %w", dVal, werr)
		}
		if code != 0 {
			return fmt.Errorf("exit code at D=%s: want 0, got %d", dVal, code)
		}
		wantEnd := tSignal.Add(D)
		if clientEnd.Before(wantEnd.Add(-ptTol)) || clientEnd.After(wantEnd.Add(ptTol)) {
			return fmt.Errorf("admitted tunnel reset at %s after signal with D=%s, want D+/-1s", clientEnd.Sub(tSignal).Round(time.Millisecond), dVal)
		}
		if exitAt.Sub(tSignal) > D+ptTol {
			return fmt.Errorf("process ended %s after signal with D=%s, want within D+1s", exitAt.Sub(tSignal).Round(time.Millisecond), dVal)
		}
		select {
		case res := <-farEnd:
			if errors.Is(res.err, io.EOF) {
				return fmt.Errorf("admitted tunnel far side saw an ordinary end at D=%s instead of a reset", dVal)
			}
			if !ptIsReset(res.err) && !errors.Is(res.err, syscall.EPIPE) {
				return fmt.Errorf("admitted tunnel far side ended with %v at D=%s, want reset", res.err, dVal)
			}
			if res.at.IsZero() {
				return fmt.Errorf("admitted tunnel far side recorded no reset time at D=%s", dVal)
			}
			if D > 0 {
				if res.at.Before(wantEnd.Add(-ptTol)) || res.at.After(wantEnd.Add(ptTol)) {
					return fmt.Errorf("admitted tunnel far side reset at %s after signal with D=%s, want D+/-1s",
						res.at.Sub(tSignal).Round(time.Millisecond), dVal)
				}
			} else if res.at.Sub(tSignal) > ptTol {
				return fmt.Errorf("admitted tunnel far side was reset %s after signal with D=%s, want at the signal (+1s tolerance)",
					res.at.Sub(tSignal).Round(time.Millisecond), dVal)
			}
		case <-time.After(3 * time.Second):
			return fmt.Errorf("admitted tunnel far side did not observe the reset at D=%s", dVal)
		}
		if errs := srv.Errors(); len(errs) > 0 {
			return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
		}
		return nil
	}
	resp, err := ReadResponse(br, true)
	if err != nil {
		return fmt.Errorf("read CONNECT response: %w", err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	got := make([]byte, len(banner))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != banner {
		return fmt.Errorf("tunnel banner: got %q err %v, want %q", string(got), err, banner)
	}
	if _, err := io.WriteString(conn, "BEFORE-SIGNAL"); err != nil {
		return fmt.Errorf("write before signal: %w", err)
	}
	echo := make([]byte, len("BEFORE-SIGNAL"))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(br, echo); err != nil || string(echo) != "BEFORE-SIGNAL" {
		return fmt.Errorf("tunnel echo before signal: got %q err %v", string(echo), err)
	}
	tSignal := time.Now()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("signal: %w", err)
	}
	if D > 0 {
		// The signal itself must not end an open tunnel: it still works
		// before D.
		time.Sleep(500 * time.Millisecond)
		if _, err := io.WriteString(conn, "DURING-DRAIN"); err != nil {
			return fmt.Errorf("write during drain before D: %w", err)
		}
		gotEcho := make([]byte, len("DURING-DRAIN"))
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(br, gotEcho); err != nil || string(gotEcho) != "DURING-DRAIN" {
			return fmt.Errorf("tunnel did not work during drain before D=%s: got %q err %v", dVal, string(gotEcho), err)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(D + ptTol + 2*time.Second))
	cErr := waitOneReadErr(br)
	clientEnd := time.Now()
	if errors.Is(cErr, io.EOF) {
		return fmt.Errorf("client saw an ordinary end (FIN/EOF) at D=%s instead of a reset", dVal)
	}
	if !ptIsReset(cErr) {
		return fmt.Errorf("client connection ended with %v at D=%s, want ECONNRESET", cErr, dVal)
	}
	code, werr := p.Wait(D + 3*time.Second)
	exitAt := time.Now()
	if werr != nil {
		return fmt.Errorf("proxy did not exit after D=%s: %w", dVal, werr)
	}
	if code != 0 {
		return fmt.Errorf("exit code at D=%s: want 0, got %d", dVal, code)
	}
	wantEnd := tSignal.Add(D)
	if D > 0 {
		if clientEnd.Before(wantEnd.Add(-ptTol)) || clientEnd.After(wantEnd.Add(ptTol)) {
			return fmt.Errorf("client reset at %s after signal with D=%s, want D+/-1s", clientEnd.Sub(tSignal).Round(time.Millisecond), dVal)
		}
		if exitAt.Sub(tSignal) > D+ptTol {
			return fmt.Errorf("process exit at %s after signal with D=%s, want within D+1s", exitAt.Sub(tSignal).Round(time.Millisecond), dVal)
		}
	} else {
		if clientEnd.Sub(tSignal) > ptTol {
			return fmt.Errorf("client was reset %s after signal with D=%s, want at the signal (+1s tolerance)", clientEnd.Sub(tSignal).Round(time.Millisecond), dVal)
		}
		if exitAt.Sub(tSignal) > ptTol {
			return fmt.Errorf("process exited %s after signal with D=%s, want at the signal (+1s tolerance)", exitAt.Sub(tSignal).Round(time.Millisecond), dVal)
		}
	}
	select {
	case res := <-farEnd:
		if errors.Is(res.err, io.EOF) {
			return fmt.Errorf("far side saw an ordinary end (FIN/EOF) at D=%s instead of a reset", dVal)
		}
		if !ptIsReset(res.err) && !errors.Is(res.err, syscall.EPIPE) {
			return fmt.Errorf("far side ended with %v at D=%s, want reset", res.err, dVal)
		}
		if res.at.IsZero() {
			return fmt.Errorf("far side recorded no reset time at D=%s", dVal)
		}
		if D > 0 {
			if res.at.Before(wantEnd.Add(-ptTol)) || res.at.After(wantEnd.Add(ptTol)) {
				return fmt.Errorf("far side reset at %s after signal with D=%s, want D+/-1s",
					res.at.Sub(tSignal).Round(time.Millisecond), dVal)
			}
		} else if res.at.Sub(tSignal) > ptTol {
			return fmt.Errorf("far side was reset %s after signal with D=%s, want at the signal (+1s tolerance)",
				res.at.Sub(tSignal).Round(time.Millisecond), dVal)
		}
	case <-time.After(3 * time.Second):
		return fmt.Errorf("far side did not observe the reset at D=%s", dVal)
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

func waitOneReadErr(br *bufio.Reader) error {
	buf := make([]byte, 256)
	for {
		n, err := br.Read(buf)
		if n > 0 {
			continue
		}
		if err == nil {
			continue
		}
		return err
	}
}

func ptTunnel17AdmittedConnect(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	return ptTunnel17DrainSub(ctx, cc, k, "3s", 3*time.Second, true)
}

// ---------------------------------------------------------------------------
// FEAT-RULE-43 / TUNNEL-6 (T2): -tunnel-setup-timeout bounds the whole
// set-up from admission to outcome.

func runPtRuleTunnel6Setup(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var failures []error
	if err := ptTunnel6InterimSub(ctx, cc, k); err != nil {
		failures = append(failures, fmt.Errorf("interim-103s-forever: %w", err))
	}
	if err := ptTunnel6After407Sub(ctx, cc, k); err != nil {
		failures = append(failures, fmt.Errorf("after-first-407: %w", err))
	}
	if err := ptTunnel6KDCWaitSub(ctx, cc, k); err != nil {
		failures = append(failures, fmt.Errorf("while-waiting-for-KDC: %w", err))
	}
	if err := ptTunnel6DisabledSub(ctx, cc, k); err != nil {
		failures = append(failures, fmt.Errorf("disabled-by-0: %w", err))
	}
	if err := ptTunnel6DefaultUsage(ctx, cc); err != nil {
		failures = append(failures, fmt.Errorf("default-10m-usage: %w", err))
	}
	if err := ptTunnel6QueueSub(ctx, cc, k); err != nil {
		failures = append(failures, fmt.Errorf("max-conns-queue-time: %w", err))
	}
	return errors.Join(failures...)
}

func ptCheckProxyStatusError(fields []HeaderField, want string) error {
	if hasProxyStatusError(fields, want) {
		return nil
	}
	return fmt.Errorf("Proxy-Status: want error=%s, got errors %v (whole value %q)", want, proxyStatusErrors(fields), ruleHeaderJoined(fields, "Proxy-Status"))
}

func ptTunnel6InterimSub(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	const S = 2 * time.Second
	var contactAt atomic.Int64
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		contactAt.Store(time.Now().UnixNano())
		for {
			if _, err := io.WriteString(pc.conn, "HTTP/1.1 103 Early Hints\r\n\r\n"); err != nil {
				return
			}
			time.Sleep(800 * time.Millisecond)
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443",
		"-response-timeout", "4s", "-tunnel-setup-timeout", S.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	tSend := time.Now()
	if err := ptWriteConnect(conn, "example.com:443"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	code, fields, answerAt, err := ptReadFinalHead(conn, S+3*time.Second)
	if err != nil {
		return fmt.Errorf("no final answer to CONNECT with 103 every 0.8s after S=2s and R=4s: %w", err)
	}
	if code != 504 {
		return fmt.Errorf("status: want 504 after -tunnel-setup-timeout 2s (R=4s, 103 keeps resetting R), got %d; Proxy-Status %q",
			code, ruleHeaderJoined(fields, "Proxy-Status"))
	}
	if err := ptCheckProxyStatusError(fields, "http_response_timeout"); err != nil {
		return fmt.Errorf("setup timeout while waiting for upstream answer: %w", err)
	}
	contact := time.Unix(0, contactAt.Load())
	if !contact.IsZero() {
		if answerAt.Before(tSend.Add(S - ptTol)) {
			return fmt.Errorf("504 arrived %s after CONNECT, before S-tolerance (want at S=2s)",
				answerAt.Sub(tSend).Round(time.Millisecond))
		}
		if answerAt.After(contact.Add(S + ptTol)) {
			return fmt.Errorf("504 arrived %s after first contact, later than S+1s (want at S=2s)",
				answerAt.Sub(contact).Round(time.Millisecond))
		}
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

func ptTunnel6After407Sub(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	const S = 3 * time.Second
	var asks atomic.Int32
	var firstContactAt atomic.Int64
	var answerAfter407 atomic.Bool
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		for {
			req, err := ReadRequest(br, true)
			if err != nil {
				return
			}
			if req.Method != "CONNECT" {
				pc.srv.AddErr("method %q, want CONNECT", req.Method)
				return
			}
			n := asks.Add(1)
			if n == 1 {
				firstContactAt.Store(time.Now().UnixNano())
				time.Sleep(2 * time.Second)
				if _, err := io.WriteString(pc.conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"); err != nil {
					return
				}
				continue
			}
			if n == 2 {
				for {
					if _, err := io.WriteString(pc.conn, "HTTP/1.1 103 Early Hints\r\n\r\n"); err != nil {
						return
					}
					time.Sleep(800 * time.Millisecond)
				}
			}
			answerAfter407.Store(true)
			_, _ = io.WriteString(pc.conn, "HTTP/1.1 500 Unexpected Third Ask\r\nContent-Length: 0\r\n\r\n")
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443",
		"-response-timeout", "4s", "-tunnel-setup-timeout", S.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	tSend := time.Now()
	if err := ptWriteConnect(conn, "example.com:443"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	code, fields, answerAt, err := ptReadFinalHead(conn, S+5*time.Second)
	if err != nil {
		return fmt.Errorf("no final answer after first 407 and stalled second CONNECT: %w", err)
	}
	if code != 504 {
		return fmt.Errorf("status after first 407 then S expiry: want 504, got %d (Proxy-Status %q)",
			code, ruleHeaderJoined(fields, "Proxy-Status"))
	}
	if err := ptCheckProxyStatusError(fields, "http_response_timeout"); err != nil {
		return fmt.Errorf("S passed after first 407: %w (must be the S timeout, not the 407 row)", err)
	}
	if asks.Load() < 2 {
		return fmt.Errorf("upstream saw %d CONNECT(s), want first and second after 407", asks.Load())
	}
	if answerAt.Before(tSend.Add(S - ptTol)) {
		return fmt.Errorf("504 arrived %s after admission, before S=3s", answerAt.Sub(tSend).Round(time.Millisecond))
	}
	contact := time.Unix(0, firstContactAt.Load())
	if !contact.IsZero() && answerAt.After(contact.Add(S+ptTol)) {
		return fmt.Errorf("504 arrived %s after first contact with S=3s, want no later than S+1s (a 407 must not restart S)",
			answerAt.Sub(contact).Round(time.Millisecond))
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

func ptReadKDCPID(k *env.KDC) (int, error) {
	data, err := os.ReadFile(k.Dir + "/kdc.pid")
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("bad kdc pid %q", strings.TrimSpace(string(data)))
	}
	return pid, nil
}

func ptTunnel6KDCWaitSub(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	const S = 2 * time.Second
	contact := make(chan string, 4)
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			return
		}
		contact <- req.Method + " " + req.Target
		select {
		case <-pc.srv.closed:
		case <-time.After(5 * time.Second):
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443",
		"-response-timeout", "0", "-tunnel-setup-timeout", S.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	pid, err := ptReadKDCPID(k)
	if err != nil {
		return err
	}
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		return fmt.Errorf("freeze lab KDC: %w", err)
	}
	resumed := false
	resume := func() {
		if !resumed {
			_ = syscall.Kill(pid, syscall.SIGCONT)
			resumed = true
		}
	}
	defer resume()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		resume()
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	tSend := time.Now()
	if err := ptWriteConnect(conn, "example.com:443"); err != nil {
		resume()
		return fmt.Errorf("write CONNECT: %w", err)
	}
	code, fields, answerAt, err := ptReadFinalHead(conn, S+4*time.Second)
	resume()
	if err != nil {
		return fmt.Errorf("no final answer while waiting for frozen KDC with S=2s: %w", err)
	}
	select {
	case got := <-contact:
		return fmt.Errorf("upstream was contacted (%s) while the request waited for the KDC; want no contact and 504 or early 502 proxy_internal_error", got)
	default:
	}
	if code != 504 && code != 502 {
		return fmt.Errorf("status while waiting for KDC: want 504 after S or an early 502 proxy_internal_error, got %d (Proxy-Status %q)",
			code, ruleHeaderJoined(fields, "Proxy-Status"))
	}
	if err := ptCheckProxyStatusError(fields, "proxy_internal_error"); err != nil {
		return fmt.Errorf("waiting for a frozen KDC: %w", err)
	}
	if code == 504 {
		if answerAt.Before(tSend.Add(S-ptTol)) || answerAt.After(tSend.Add(S+ptTol)) {
			return fmt.Errorf("504 arrived %s after CONNECT with S=2s, want S+/-1s", answerAt.Sub(tSend).Round(time.Millisecond))
		}
	} else if answerAt.After(tSend.Add(S + ptTol)) {
		return fmt.Errorf("502 arrived %s after CONNECT: S=2s clearly came first, want 504 proxy_internal_error",
			answerAt.Sub(tSend).Round(time.Millisecond))
	}
	return nil
}

func ptTunnel6DisabledSub(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		for i := 0; i < 4; i++ {
			if _, err := io.WriteString(pc.conn, "HTTP/1.1 103 Early Hints\r\n\r\n"); err != nil {
				return
			}
			time.Sleep(400 * time.Millisecond)
		}
		_, _ = io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\nPT-T6-DISABLED-BANNER")
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443",
		"-response-timeout", "4s", "-tunnel-setup-timeout", "0")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	if err := ptWriteConnect(conn, "example.com:443"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	code, fields, _, err := ptReadFinalHead(conn, 4*time.Second)
	if err != nil {
		return fmt.Errorf("with -tunnel-setup-timeout 0 no final answer: %w", err)
	}
	if code != 200 {
		return fmt.Errorf("-tunnel-setup-timeout 0 must switch S off: got status %d (Proxy-Status %q) while upstream sent 103s then 200",
			code, ruleHeaderJoined(fields, "Proxy-Status"))
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

func ptTunnel6DefaultUsage(ctx context.Context, cc *CaseContext) error {
	code, _, errText, err := runBinary(ctx, cc.Bin, nil, "-h")
	if err != nil {
		return fmt.Errorf("run -h: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("-h exit code: want 0, got %d; stderr %q", code, errText)
	}
	blocks := splitHelpFlags(errText)
	block, ok := blocks["tunnel-setup-timeout"]
	if !ok {
		return fmt.Errorf("usage has no flag -tunnel-setup-timeout (the tunnel setup limit flag is missing); stderr:\n%s", tailLines(errText, 20))
	}
	raw, ok := helpFlagDefault(block)
	if !ok {
		return fmt.Errorf("usage for -tunnel-setup-timeout shows no default:\n%s", block)
	}
	got, perr := time.ParseDuration(strings.Trim(raw, `"`))
	if perr != nil {
		return fmt.Errorf("usage for -tunnel-setup-timeout default %q is not a duration: %v", raw, perr)
	}
	if got != 10*time.Minute {
		return fmt.Errorf("usage default for -tunnel-setup-timeout: want 10m, got %s", got)
	}
	return nil
}

func ptTunnel6QueueSub(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	const S = 2 * time.Second
	firstReq := make(chan struct{}, 1)
	secondContact := make(chan time.Time, 1)
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		for {
			req, err := ReadRequest(br, true)
			if err != nil {
				return
			}
			if req.Method != "CONNECT" {
				pc.srv.AddErr("method %q, want CONNECT", req.Method)
				return
			}
			if ptSameTarget(req.Target, "first.example:443") {
				firstReq <- struct{}{}
				_, _ = io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				// Keep the first tunnel open until reset.
				_, _ = io.Copy(io.Discard, br)
				return
			}
			secondContact <- time.Now()
			_, _ = io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\nPT-T6-QUEUE-BANNER")
			_, _ = io.Copy(io.Discard, br)
			return
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443",
		"-max-conns", "1", "-tunnel-setup-timeout", S.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	first, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial first client: %w", err)
	}
	defer first.Close()
	resp1, _, err := ptOpenTunnel(first, "first.example:443")
	if err != nil {
		return err
	}
	if resp1.StatusCode != 200 {
		return fmt.Errorf("first tunnel status: want 200, got %d", resp1.StatusCode)
	}
	select {
	case <-firstReq:
	case <-time.After(2 * time.Second):
		return errors.New("upstream did not see first CONNECT")
	}
	second, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial second client: %w", err)
	}
	defer second.Close()
	if err := ptWriteConnect(second, "second.example:443"); err != nil {
		return fmt.Errorf("write second CONNECT: %w", err)
	}
	// S=2s must not run while the client waits for the max-conns place.
	_ = second.SetReadDeadline(time.Now().Add(S + 1200*time.Millisecond))
	br2 := bufio.NewReader(second)
	var early []byte
	buf := make([]byte, 256)
	n, rerr := br2.Read(buf)
	if n > 0 {
		early = append(early, buf[:n]...)
	}
	if n > 0 || (rerr != nil && !isRuleTimeout(rerr)) {
		return fmt.Errorf("second client got answer/close while waiting for the -max-conns place: %s (err %v); queue time must not count towards S",
			rawSnippet(early, 128), rerr)
	}
	select {
	case at := <-secondContact:
		return fmt.Errorf("upstream was contacted for the second CONNECT at +%s while the -max-conns place was still held",
			time.Since(at).Round(time.Millisecond))
	default:
	}
	closeRuleReset(first)
	_ = second.SetReadDeadline(time.Now().Add(4 * time.Second))
	resp2, err := ReadResponse(br2, true)
	if err != nil {
		return fmt.Errorf("second client after place freed: %w", err)
	}
	if resp2.StatusCode == 504 {
		return fmt.Errorf("second client got 504 after its -max-conns wait: time in the queue must not count towards -tunnel-setup-timeout")
	}
	if resp2.StatusCode != 200 {
		return fmt.Errorf("second client after place freed: want 200, got %d (Proxy-Status %q)",
			resp2.StatusCode, ruleHeaderJoined(resp2.Fields, "Proxy-Status"))
	}
	_ = second.SetReadDeadline(time.Now().Add(2 * time.Second))
	banner := make([]byte, len("PT-T6-QUEUE-BANNER"))
	if _, err := io.ReadFull(br2, banner); err != nil || string(banner) != "PT-T6-QUEUE-BANNER" {
		return fmt.Errorf("second tunnel banner after queue wait: got %q err %v", string(banner), err)
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ---------------------------------------------------------------------------
// FEAT-RULE-44 / TUNNEL-19 (T3): -max-conns counts half-closed tunnels and a
// further CONNECT reaches nobody until a place is free.

func runPtRuleTunnel19(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var mu sync.Mutex
	var reqs []string
	reqCh := make(chan string, 8)
	bEOF := make(chan struct{}, 1)
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		mu.Lock()
		reqs = append(reqs, req.Target)
		mu.Unlock()
		reqCh <- req.Target
		if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if ptSameTarget(req.Target, "b.example:443") {
			// A half-closed tunnel: read until the client's FIN passes on,
			// then send a reverse marker; keep the connection open.
			stream := ptStartStream(br)
			data, rerr, _, timedOut := stream.Wait(3 * time.Second)
			_ = data
			if timedOut || !errors.Is(rerr, io.EOF) {
				pc.srv.AddErr("half-closed tunnel: want passed-on FIN at far side, got %v timedOut=%v", rerr, timedOut)
				return
			}
			close(bEOF)
			if _, err := io.WriteString(pc.conn, "PT-T19-REVERSE-AFTER-HALF-CLOSE"); err != nil {
				return
			}
			time.Sleep(4 * time.Second)
			return
		}
		_, _ = io.Copy(io.Discard, br)
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-max-conns", "2", "-idle-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	a, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial A: %w", err)
	}
	defer a.Close()
	respA, _, err := ptOpenTunnel(a, "a.example:443")
	if err != nil {
		return fmt.Errorf("A: %w", err)
	}
	if respA.StatusCode != 200 {
		return fmt.Errorf("A CONNECT status: want 200, got %d", respA.StatusCode)
	}
	b, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial B: %w", err)
	}
	defer b.Close()
	respB, _, err := ptOpenTunnel(b, "b.example:443")
	if err != nil {
		return fmt.Errorf("B: %w", err)
	}
	if respB.StatusCode != 200 {
		return fmt.Errorf("B CONNECT status: want 200, got %d", respB.StatusCode)
	}
	if _, err := io.WriteString(b, "B-UPLOAD"); err != nil {
		return fmt.Errorf("B write: %w", err)
	}
	if cw, ok := b.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			return fmt.Errorf("B half-close: %w", err)
		}
	} else {
		return errors.New("B cannot CloseWrite")
	}
	select {
	case <-bEOF:
	case <-time.After(3 * time.Second):
		return errors.New("half-closed tunnel B did not pass its client FIN to the far side")
	}
	// The half-closed tunnel stays open in the reverse direction.
	_ = b.SetReadDeadline(time.Now().Add(3 * time.Second))
	rev := make([]byte, len("PT-T19-REVERSE-AFTER-HALF-CLOSE"))
	if _, err := io.ReadFull(b, rev); err != nil || string(rev) != "PT-T19-REVERSE-AFTER-HALF-CLOSE" {
		return fmt.Errorf("half-closed tunnel reverse data: got %q err %v", string(rev), err)
	}
	_ = b.SetReadDeadline(time.Time{})

	c, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial C: %w", err)
	}
	defer c.Close()
	if err := ptWriteConnect(c, "c.example:443"); err != nil {
		return fmt.Errorf("write C CONNECT: %w", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	brC := bufio.NewReader(c)
	cEarly := make([]byte, 64)
	nC, errC := brC.Read(cEarly)
	if nC > 0 || (errC != nil && !isRuleTimeout(errC)) {
		return fmt.Errorf("third client's CONNECT got %s (err %v) while two tunnels (one half-closed) held the two -max-conns places",
			rawSnippet(cEarly[:nC], 128), errC)
	}
	mu.Lock()
	before := append([]string(nil), reqs...)
	mu.Unlock()
	for _, t := range before {
		if ptSameTarget(t, "c.example:443") {
			return fmt.Errorf("third client's CONNECT reached the upstream proxy (%s) while no place was free", t)
		}
	}
	// Close the half-closed tunnel fully; a place becomes free and C is served.
	closeRuleReset(b)
	_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
	respC, err := ReadResponse(brC, true)
	if err != nil {
		return fmt.Errorf("third client after closing half-closed B: %w", err)
	}
	if respC.StatusCode != 200 {
		return fmt.Errorf("third client after place freed: want 200, got %d (Proxy-Status %q)",
			respC.StatusCode, ruleHeaderJoined(respC.Fields, "Proxy-Status"))
	}
	mu.Lock()
	defer mu.Unlock()
	sawC := false
	for _, t := range reqs {
		if ptSameTarget(t, "c.example:443") {
			sawC = true
		}
	}
	if !sawC {
		return errors.New("third client got 200 without an upstream CONNECT after the place was freed")
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ---------------------------------------------------------------------------
// FEAT-RULE-45 / TUNNEL-20 (T5): one INFO line msg "tunnel closed" per
// tunnel, with the fields of the rule, for each of six reasons and none for a
// refused CONNECT.

func ptProxyStatusMembers(fields []HeaderField) []string {
	var out []string
	for _, f := range fields {
		if !strings.EqualFold(f.Name, "Proxy-Status") {
			continue
		}
		out = append(out, ptSplitCommaList(f.Value)...)
	}
	return out
}

func ptSplitCommaList(s string) []string {
	var out []string
	var b strings.Builder
	inQuote := false
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			b.WriteRune(r)
			escaped = false
		case r == '\\' && inQuote:
			b.WriteRune(r)
			escaped = true
		case r == '"':
			inQuote = !inQuote
			b.WriteRune(r)
		case r == ',' && !inQuote:
			if t := strings.TrimSpace(b.String()); t != "" {
				out = append(out, t)
			}
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	if t := strings.TrimSpace(b.String()); t != "" {
		out = append(out, t)
	}
	return out
}

type ptStatusMember struct {
	name   string
	params map[string]string
	raw    string
}

func ptParseStatusMember(member string) (ptStatusMember, error) {
	parts := ptSplitSemicolon(member)
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		return ptStatusMember{}, fmt.Errorf("empty Proxy-Status member %q", member)
	}
	m := ptStatusMember{name: strings.TrimSpace(parts[0]), params: map[string]string{}, raw: member}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
			val = val[1 : len(val)-1]
		}
		m.params[key] = val
	}
	return m, nil
}

func ptSplitSemicolon(s string) []string {
	var out []string
	var b strings.Builder
	inQuote := false
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			b.WriteRune(r)
			escaped = false
		case r == '\\' && inQuote:
			b.WriteRune(r)
			escaped = true
		case r == '"':
			inQuote = !inQuote
			b.WriteRune(r)
		case r == ';' && !inQuote:
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	out = append(out, b.String())
	return out
}

func runPtRuleTunnel20(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var failures []error
	if err := ptLogCaseMainReasons(ctx, cc, k); err != nil {
		failures = append(failures, err)
	}
	if err := ptLogCaseShutdown(ctx, cc, k); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

const (
	ptMarkerUp      = "PT-T20-UPLOAD-MARKER-0123456789"
	ptMarkerDown    = "PT-T20-DOWNLOAD-MARKER-9876543210"
	ptHeaderSentine = "PT-T20-HEADER-SENTINEL-VALUE"
)

func ptValidateTunnelLine(entry ptLogEntry, clientAddr, target, upstreamAddr string, allowNoUpstream bool) error {
	obj := entry.obj
	if obj["level"] != "INFO" {
		return fmt.Errorf("tunnel closed log level: want INFO, got %v (raw %s)", obj["level"], entry.raw)
	}
	if obj["msg"] != ptTunnel {
		return fmt.Errorf("log msg: want %q, got %v", ptTunnel, obj["msg"])
	}
	for _, f := range []string{"client_addr", "target", "reason", "bytes_up", "bytes_down"} {
		v, ok := obj[f]
		if !ok || v == nil || v == "" {
			return fmt.Errorf("tunnel closed line missing field %s: %s", f, entry.raw)
		}
	}
	if got, _ := obj["client_addr"].(string); got != clientAddr {
		return fmt.Errorf("client_addr: want %q, got %v", clientAddr, obj["client_addr"])
	}
	if got, _ := obj["target"].(string); !ptSameTarget(got, target) {
		return fmt.Errorf("target: want %q (host case and leading zeros of port free), got %v", target, obj["target"])
	}
	if allowNoUpstream {
		if _, ok := obj["upstream_addr"]; ok {
			return fmt.Errorf("direct mode tunnel closed line has upstream_addr: %s", entry.raw)
		}
	} else if got, _ := obj["upstream_addr"].(string); got != upstreamAddr {
		return fmt.Errorf("upstream_addr: want %q, got %v", upstreamAddr, obj["upstream_addr"])
	}
	if _, ok := ptLogInt(obj, "bytes_up"); !ok {
		return fmt.Errorf("bytes_up is not a non-negative integer: %v", obj["bytes_up"])
	}
	if _, ok := ptLogInt(obj, "bytes_down"); !ok {
		return fmt.Errorf("bytes_down is not a non-negative integer: %v", obj["bytes_down"])
	}
	return nil
}

func ptCheckCounts(entry ptLogEntry, label string, upMin, upMax, downMin, downMax int64, exact bool) error {
	up, _ := ptLogInt(entry.obj, "bytes_up")
	down, _ := ptLogInt(entry.obj, "bytes_down")
	if exact {
		if up != upMin || down != downMin {
			return fmt.Errorf("%s: completed byte counts want bytes_up=%d bytes_down=%d, got bytes_up=%d bytes_down=%d",
				label, upMin, downMin, up, down)
		}
		return nil
	}
	if up < upMin || up > upMax {
		return fmt.Errorf("%s: bytes_up=%d outside Undecided bounds [%d, %d] (bytes far side read .. bytes client sent)", label, up, upMin, upMax)
	}
	if down < downMin || down > downMax {
		return fmt.Errorf("%s: bytes_down=%d outside Undecided bounds [%d, %d] (bytes client read .. bytes far side sent)", label, down, downMin, downMax)
	}
	return nil
}

type ptServerObs struct {
	done       chan struct{}
	clientAddr string
	upRecv     int64
	downSent   int64
	err        string
}

func ptExtractNegotiateToken(auth string) string {
	f := strings.Fields(auth)
	if len(f) == 2 && strings.EqualFold(f[0], "Negotiate") {
		return f[1]
	}
	return ""
}

func ptCheckLogLineLeak(raw string, tokens []string) error {
	for _, bad := range []string{
		ptMarkerUp, ptMarkerDown, ptHeaderSentine,
		"Proxy-Authorization", "Proxy-Authenticate", "Proxy-Authentication-Info",
		"X-Log-Sentinel",
	} {
		if strings.Contains(raw, bad) {
			return fmt.Errorf("tunnel closed line contains %q: %s", bad, rawSnippet([]byte(raw), 256))
		}
	}
	for _, tok := range tokens {
		if tok != "" && strings.Contains(raw, tok) {
			return fmt.Errorf("tunnel closed line contains a token: %s", rawSnippet([]byte(raw), 256))
		}
	}
	return nil
}

func ptWaitObsDone(obs *ptServerObs, timeout time.Duration) error {
	select {
	case <-obs.done:
		return nil
	case <-time.After(timeout):
		return errors.New("far side watcher did not finish")
	}
}

func ptLogCaseMainReasons(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	const T = 2 * time.Second
	const lineWait = T + ptF + 7*time.Second
	var mu sync.Mutex
	obsByTarget := map[string]*ptServerObs{}
	var tokens []string
	getObs := func(key string) *ptServerObs {
		mu.Lock()
		defer mu.Unlock()
		return obsByTarget[key]
	}
	registerObs := func(target string) *ptServerObs {
		obs := &ptServerObs{done: make(chan struct{})}
		mu.Lock()
		obsByTarget[target] = obs
		mu.Unlock()
		return obs
	}
	stopWrite := make(chan struct{})
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		if tok := ptExtractNegotiateToken(req.Joined("Proxy-Authorization")); tok != "" {
			mu.Lock()
			tokens = append(tokens, tok)
			mu.Unlock()
		}
		if ptSameTarget(req.Target, "refused.example:443") {
			_, _ = io.WriteString(pc.conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny")
			return
		}
		key := ""
		for _, cand := range []string{
			"completed.example:443", "client-abort.example:443", "remote-abort.example:443",
			"idle.example:443", "write.example:443",
		} {
			if ptSameTarget(req.Target, cand) {
				key = cand
				break
			}
		}
		if key == "" {
			pc.srv.AddErr("unexpected CONNECT target %q", req.Target)
			_, _ = io.WriteString(pc.conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny")
			return
		}
		obs := getObs(key)
		if obs == nil {
			pc.srv.AddErr("no state registered for target %s", key)
			return
		}
		defer close(obs.done)
		if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			obs.err = fmt.Sprintf("write 200: %v", err)
			return
		}
		switch key {
		case "completed.example:443":
			if _, err := io.WriteString(pc.conn, ptMarkerDown); err != nil {
				obs.err = fmt.Sprintf("write down marker: %v", err)
				return
			}
			if err := pc.CloseWrite(); err != nil {
				obs.err = fmt.Sprintf("close write: %v", err)
				return
			}
			stream := ptStartStream(br)
			data, rerr, _, timedOut := stream.Wait(10 * time.Second)
			if timedOut {
				obs.err = "completed: far side stayed open waiting for client FIN"
			} else if !errors.Is(rerr, io.EOF) {
				obs.err = fmt.Sprintf("completed: far side want client FIN, got %v", rerr)
			}
			obs.upRecv = int64(len(data))
			obs.downSent = int64(len(ptMarkerDown))
		case "client-abort.example:443":
			if _, err := io.WriteString(pc.conn, ptMarkerDown); err != nil {
				obs.err = fmt.Sprintf("write down marker: %v", err)
				return
			}
			stream := ptStartStream(br)
			data, rerr, _, timedOut := stream.Wait(10 * time.Second)
			if timedOut {
				obs.err = "client_aborted: far side watcher did not see the connection end within F+rest"
			} else if errors.Is(rerr, io.EOF) {
				obs.err = "client_aborted: far side saw an ordinary end instead of reset"
			}
			obs.upRecv = int64(len(data))
			obs.downSent = int64(len(ptMarkerDown))
		case "remote-abort.example:443":
			if _, err := io.WriteString(pc.conn, ptMarkerDown); err != nil {
				obs.err = fmt.Sprintf("write down marker: %v", err)
				return
			}
			stream := ptStartStream(br)
			_, ok := stream.WaitLen(len(ptMarkerUp), 4*time.Second)
			if !ok {
				obs.err = "remote_aborted: far side did not receive upload marker before reset"
			}
			data, _, _ := stream.Snapshot()
			obs.upRecv = int64(len(data))
			obs.downSent = int64(len(ptMarkerDown))
			pc.Reset()
		case "idle.example:443":
			if _, err := io.WriteString(pc.conn, ptMarkerDown); err != nil {
				obs.err = fmt.Sprintf("write down marker: %v", err)
				return
			}
			stream := ptStartStream(br)
			data, rerr, _, timedOut := stream.Wait(10 * time.Second)
			if timedOut {
				obs.err = "idle_timeout: far side did not end within T+F+1s"
			} else if errors.Is(rerr, io.EOF) {
				obs.err = "idle_timeout: far side saw an ordinary end instead of reset"
			}
			obs.upRecv = int64(len(data))
			obs.downSent = int64(len(ptMarkerDown))
		case "write.example:443":
			stream := ptStartStream(br)
			var downWrote atomic.Int64
			writerDone := make(chan error, 1)
			go func() {
				chunk := bytes.Repeat([]byte("D"), 32<<10)
				for {
					select {
					case <-stopWrite:
						writerDone <- nil
						return
					default:
					}
					_ = pc.raw.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
					n, werr := pc.conn.Write(chunk)
					if n > 0 {
						downWrote.Add(int64(n))
					}
					if werr != nil && !isRuleTimeout(werr) {
						writerDone <- werr
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
			}()
			data, rerr, _, timedOut := stream.Wait(T + ptF + 4*time.Second)
			close(stopWrite)
			werr := <-writerDone
			if timedOut {
				obs.err = "write_timeout: far side did not end within T+F+1s"
			} else if errors.Is(rerr, io.EOF) && !(werr != nil && (ptIsReset(werr) || errors.Is(werr, syscall.EPIPE))) {
				obs.err = "write_timeout: far side saw an ordinary end instead of reset"
			} else if werr != nil && !ptIsReset(werr) && !errors.Is(werr, syscall.EPIPE) {
				obs.err = fmt.Sprintf("write_timeout: far side writer ended with %v", werr)
			}
			obs.upRecv = int64(len(data))
			obs.downSent = downWrote.Load()
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-idle-timeout", T.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	open := func(target string, extra ...string) (net.Conn, *bufio.Reader, *ptServerObs, error) {
		conn, err := ptDialProxy(ctx, p.Addr)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("dial proxy: %w", err)
		}
		obs := registerObs(target)
		obs.clientAddr = conn.LocalAddr().String()
		resp, br, err := ptOpenTunnel(conn, target, extra...)
		if err != nil {
			_ = conn.Close()
			return nil, nil, nil, err
		}
		if resp.StatusCode != 200 {
			_ = conn.Close()
			return nil, nil, nil, fmt.Errorf("CONNECT %s status: want 200, got %d", target, resp.StatusCode)
		}
		return conn, br, obs, nil
	}
	checkReasons := func(obs *ptServerObs, label string) error {
		if err := ptWaitObsDone(obs, 3*time.Second); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if obs.err != "" {
			return fmt.Errorf("%s far side: %s", label, obs.err)
		}
		return nil
	}

	// 1. completed: both ends passed on, exact byte counts.
	{
		target := "completed.example:443"
		conn, br, obs, err := open(target, "X-Log-Sentinel: "+ptHeaderSentine)
		if err != nil {
			return err
		}
		clientAddr := conn.LocalAddr().String()
		if _, err := io.WriteString(conn, ptMarkerUp); err != nil {
			_ = conn.Close()
			return fmt.Errorf("completed write: %w", err)
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		stream := ptStartStream(br)
		data, rerr, _, timedOut := stream.Wait(10 * time.Second)
		if timedOut || !bytes.Equal(data, []byte(ptMarkerDown)) || !errors.Is(rerr, io.EOF) {
			_ = conn.Close()
			return fmt.Errorf("completed tunnel client read: got %s err %v timedOut=%v, want marker and EOF",
				rawSnippet(data, 128), rerr, timedOut)
		}
		entry, lerr := ptWaitTunnelLog(ctx, p, func(o map[string]any) bool {
			return o["client_addr"] == clientAddr && ptLogTargetMatches(o["target"], target)
		}, lineWait)
		_ = conn.Close()
		if lerr != nil {
			return fmt.Errorf("completed reason: %w", lerr)
		}
		if err := checkReasons(obs, "completed"); err != nil {
			return err
		}
		if obs.upRecv != int64(len(ptMarkerUp)) || obs.downSent != int64(len(ptMarkerDown)) {
			return fmt.Errorf("completed stimulus not delivered: far side read %d/%d upload and wrote %d/%d download",
				obs.upRecv, len(ptMarkerUp), obs.downSent, len(ptMarkerDown))
		}
		if err := ptValidateTunnelLine(entry, clientAddr, target, srv.Addr(), false); err != nil {
			return fmt.Errorf("completed: %w", err)
		}
		if got, _ := entry.obj["reason"].(string); got != "completed" {
			return fmt.Errorf("completed reason: want completed, got %q", got)
		}
		if err := ptCheckCounts(entry, "completed", int64(len(ptMarkerUp)), int64(len(ptMarkerUp)), int64(len(ptMarkerDown)), int64(len(ptMarkerDown)), true); err != nil {
			return err
		}
	}
	// 2. client_aborted
	{
		target := "client-abort.example:443"
		conn, br, obs, err := open(target)
		if err != nil {
			return err
		}
		clientAddr := conn.LocalAddr().String()
		gotDown := make([]byte, len(ptMarkerDown))
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(br, gotDown); err != nil {
			_ = conn.Close()
			return fmt.Errorf("client-abort read marker: %w", err)
		}
		if _, err := io.WriteString(conn, ptMarkerUp); err != nil {
			_ = conn.Close()
			return fmt.Errorf("client-abort write: %w", err)
		}
		local, _ := conn.LocalAddr().(*net.TCPAddr)
		if local != nil {
			if err := ptWaitProxyReceived(conn, ptAddrPort(p.Addr), local.Port, 3*time.Second); err != nil {
				_ = conn.Close()
				return fmt.Errorf("client-abort stimulus not received: %w", err)
			}
		}
		closeRuleReset(conn)
		entry, lerr := ptWaitTunnelLog(ctx, p, func(o map[string]any) bool {
			return o["client_addr"] == clientAddr && ptLogTargetMatches(o["target"], target)
		}, lineWait)
		if lerr != nil {
			return fmt.Errorf("client_aborted reason: %w", lerr)
		}
		if err := checkReasons(obs, "client_aborted"); err != nil {
			return err
		}
		if err := ptValidateTunnelLine(entry, clientAddr, target, srv.Addr(), false); err != nil {
			return fmt.Errorf("client_aborted: %w", err)
		}
		if got, _ := entry.obj["reason"].(string); got != "client_aborted" {
			return fmt.Errorf("client_aborted reason: want client_aborted, got %q", got)
		}
		if err := ptCheckCounts(entry, "client_aborted", obs.upRecv, int64(len(ptMarkerUp)), int64(len(gotDown)), obs.downSent, false); err != nil {
			return err
		}
	}
	// 3. remote_aborted
	{
		target := "remote-abort.example:443"
		conn, br, obs, err := open(target)
		if err != nil {
			return err
		}
		clientAddr := conn.LocalAddr().String()
		gotDown := make([]byte, len(ptMarkerDown))
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(br, gotDown); err != nil {
			_ = conn.Close()
			return fmt.Errorf("remote-abort read marker: %w", err)
		}
		if _, err := io.WriteString(conn, ptMarkerUp); err != nil {
			_ = conn.Close()
			return fmt.Errorf("remote-abort write: %w", err)
		}
		local, _ := conn.LocalAddr().(*net.TCPAddr)
		if local != nil {
			// The far side resets as soon as it reads the marker, so the proxy
			// may already have closed this socket; the far side's read proves
			// the marker was received by the proxy and passed on.
			_ = ptWaitProxyReceived(conn, ptAddrPort(p.Addr), local.Port, 3*time.Second)
		}
		clientStream := ptStartStream(br)
		entry, lerr := ptWaitTunnelLog(ctx, p, func(o map[string]any) bool {
			return o["client_addr"] == clientAddr && ptLogTargetMatches(o["target"], target)
		}, lineWait)
		if lerr != nil {
			_ = conn.Close()
			return fmt.Errorf("remote_aborted reason: %w", lerr)
		}
		if err := checkReasons(obs, "remote_aborted"); err != nil {
			_ = conn.Close()
			return err
		}
		_, cEndErr, cDone := clientStream.Snapshot()
		if !cDone {
			select {
			case <-clientStream.done:
				_, cEndErr, _ = clientStream.Snapshot()
			case <-time.After(2 * time.Second):
				_ = conn.Close()
				return errors.New("remote_aborted: client connection was not watched to its end")
			}
		}
		_ = conn.Close()
		if cEndErr != nil && errors.Is(cEndErr, io.EOF) {
			// TUNNEL-20 does not judge the reset; other cases do.
		}
		if err := ptValidateTunnelLine(entry, clientAddr, target, srv.Addr(), false); err != nil {
			return fmt.Errorf("remote_aborted: %w", err)
		}
		if got, _ := entry.obj["reason"].(string); got != "remote_aborted" {
			return fmt.Errorf("remote_aborted reason: want remote_aborted, got %q", got)
		}
		if err := ptCheckCounts(entry, "remote_aborted", obs.upRecv, int64(len(ptMarkerUp)), int64(len(gotDown)), obs.downSent, false); err != nil {
			return err
		}
	}
	// 4. idle_timeout
	{
		target := "idle.example:443"
		conn, br, obs, err := open(target)
		if err != nil {
			return err
		}
		clientAddr := conn.LocalAddr().String()
		gotDown := make([]byte, len(ptMarkerDown))
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(br, gotDown); err != nil {
			_ = conn.Close()
			return fmt.Errorf("idle read marker: %w", err)
		}
		if _, err := io.WriteString(conn, ptMarkerUp); err != nil {
			_ = conn.Close()
			return fmt.Errorf("idle write: %w", err)
		}
		local, _ := conn.LocalAddr().(*net.TCPAddr)
		if local != nil {
			if err := ptWaitProxyReceived(conn, ptAddrPort(p.Addr), local.Port, 3*time.Second); err != nil {
				_ = conn.Close()
				return fmt.Errorf("idle stimulus not received: %w", err)
			}
		}
		clientStream := ptStartStream(br)
		entry, lerr := ptWaitTunnelLog(ctx, p, func(o map[string]any) bool {
			return o["client_addr"] == clientAddr && ptLogTargetMatches(o["target"], target)
		}, lineWait)
		if lerr != nil {
			_ = conn.Close()
			return fmt.Errorf("idle_timeout reason: %w", lerr)
		}
		if err := checkReasons(obs, "idle_timeout"); err != nil {
			_ = conn.Close()
			return err
		}
		_, _, cDone := clientStream.Snapshot()
		if !cDone {
			select {
			case <-clientStream.done:
			case <-time.After(2 * time.Second):
				_ = conn.Close()
				return errors.New("idle_timeout: client connection was not watched through its end")
			}
		}
		_ = conn.Close()
		if err := ptValidateTunnelLine(entry, clientAddr, target, srv.Addr(), false); err != nil {
			return fmt.Errorf("idle_timeout: %w", err)
		}
		if got, _ := entry.obj["reason"].(string); got != "idle_timeout" {
			return fmt.Errorf("idle_timeout reason: want idle_timeout, got %q", got)
		}
		if err := ptCheckCounts(entry, "idle_timeout", obs.upRecv, int64(len(ptMarkerUp)), int64(len(gotDown)), obs.downSent, false); err != nil {
			return err
		}
	}
	// 5. write_timeout with transport-queue bounds for count-held.
	{
		target := "write.example:443"
		conn, br, obs, err := open(target)
		if err != nil {
			return err
		}
		clientAddr := conn.LocalAddr().String()
		local, ok := conn.LocalAddr().(*net.TCPAddr)
		if !ok {
			_ = conn.Close()
			return errors.New("write test: client has no local address")
		}
		commitAt := time.Now()
		var upSent atomic.Int64
		upStop := make(chan struct{})
		var upWG sync.WaitGroup
		upWG.Go(func() {
			chunk := append([]byte(ptMarkerUp), bytes.Repeat([]byte("U"), 256)...)
			for {
				select {
				case <-upStop:
					return
				default:
				}
				_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
				n, werr := conn.Write(chunk)
				if n > 0 {
					upSent.Add(int64(n))
				}
				if werr != nil && !isRuleTimeout(werr) {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
		proxyPort := ptAddrPort(p.Addr)
		prevA, prevTx := -1, -1
		prevSum := -1
		stableSince := time.Now()
		blocked := false
		var passedDown int64
		var blockedAt time.Time
		for i := 0; i < 250; i++ {
			a, aerr := ptFIONREAD(conn)
			if aerr != nil {
				close(upStop)
				upWG.Wait()
				return fmt.Errorf("invalid run: reading client receive queue: %w", aerr)
			}
			tx, terr := ptRequiredTCPTxQueue(proxyPort, local.Port)
			if terr != nil {
				close(upStop)
				upWG.Wait()
				return fmt.Errorf("invalid run: reading proxy send queue to client: %w", terr)
			}
			sum := a + br.Buffered() + tx
			if a != prevA || tx != prevTx || sum != prevSum {
				prevA, prevTx, prevSum = a, tx, sum
				stableSince = time.Now()
			} else if sum > 0 && time.Since(stableSince) >= 150*time.Millisecond && upSent.Load() > 0 {
				blocked = true
				passedDown = int64(sum)
				blockedAt = time.Now()
				break
			}
			if time.Since(commitAt) > T+ptF+3*time.Second {
				close(upStop)
				upWG.Wait()
				return fmt.Errorf("invalid run: blocked write was not shown stable within 3s of T+F (client queue %d, proxy queue %d, buffered %d)",
					a, tx, br.Buffered())
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !blocked {
			close(upStop)
			_ = conn.Close()
			upWG.Wait()
			return errors.New("invalid run: write was not shown blocked before it ended")
		}
		entry, lerr := ptWaitTunnelLog(ctx, p, func(o map[string]any) bool {
			return o["client_addr"] == clientAddr && ptLogTargetMatches(o["target"], target)
		}, T+ptF+ptTol+8*time.Second)
		close(upStop)
		_ = conn.Close()
		upWG.Wait()
		if lerr != nil {
			return fmt.Errorf("write_timeout reason: %w", lerr)
		}
		if err := checkReasons(obs, "write_timeout"); err != nil {
			return err
		}
		if err := ptValidateTunnelLine(entry, clientAddr, target, srv.Addr(), false); err != nil {
			return fmt.Errorf("write_timeout: %w", err)
		}
		if got, _ := entry.obj["reason"].(string); got != "write_timeout" {
			return fmt.Errorf("write_timeout reason: want write_timeout, got %q", got)
		}
		entryDown, _ := ptLogInt(entry.obj, "bytes_down")
		if entryDown != passedDown {
			return fmt.Errorf("write_timeout bytes_down=%d, want %d bytes shown passed on before T by transport queues (count-held must not count received bytes)",
				entryDown, passedDown)
		}
		if entryUp, _ := ptLogInt(entry.obj, "bytes_up"); entryUp < obs.upRecv || entryUp > upSent.Load() {
			return fmt.Errorf("write_timeout bytes_up=%d outside Undecided bounds [%d, %d]", entryUp, obs.upRecv, upSent.Load())
		}
		_ = blockedAt
	}
	// 6. Refused CONNECTs must produce no tunnel closed line.
	ownAddr := ""
	{
		conn, err := ptDialProxy(ctx, p.Addr)
		if err != nil {
			return fmt.Errorf("refused own 403 dial: %w", err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		ownAddr = conn.LocalAddr().String()
		if err := ptWriteConnect(conn, "example.com:25"); err != nil {
			_ = conn.Close()
			return fmt.Errorf("refused own 403 write: %w", err)
		}
		resp, err := ReadResponse(bufio.NewReader(conn), true)
		_ = conn.Close()
		if err != nil {
			return fmt.Errorf("refused own 403 read: %w", err)
		}
		if resp.StatusCode != 403 {
			return fmt.Errorf("port not allowed status: want 403, got %d", resp.StatusCode)
		}

		conn2, err := ptDialProxy(ctx, p.Addr)
		if err != nil {
			return fmt.Errorf("refused upstream 403 dial: %w", err)
		}
		_ = conn2.SetDeadline(time.Now().Add(3 * time.Second))
		if err := ptWriteConnect(conn2, "refused.example:443"); err != nil {
			_ = conn2.Close()
			return fmt.Errorf("refused upstream 403 write: %w", err)
		}
		resp2, err := ReadResponse(bufio.NewReader(conn2), true)
		if err != nil {
			_ = conn2.Close()
			return fmt.Errorf("refused upstream 403 read: %w", err)
		}
		if resp2.StatusCode != 403 {
			_ = conn2.Close()
			return fmt.Errorf("upstream refusal status: want 403, got %d", resp2.StatusCode)
		}
		_ = conn2.Close()
		time.Sleep(300 * time.Millisecond)
		mu.Lock()
		allTokens := append([]string(nil), tokens...)
		mu.Unlock()
		for _, line := range ptTunnelClosedLogs(p.Stderr()) {
			ca, _ := line.obj["client_addr"].(string)
			tg, _ := line.obj["target"].(string)
			if ca == ownAddr || ptSameTarget(tg, "refused.example:443") {
				return fmt.Errorf("tunnel closed line written for a refused CONNECT: %s", rawSnippet([]byte(line.raw), 256))
			}
			if err := ptCheckLogLineLeak(line.raw, allTokens); err != nil {
				return err
			}
		}
	}
	// Exactly one line per tunnel, in total and for each client address.
	logs := ptTunnelClosedLogs(p.Stderr())
	counts := map[string]int{}
	for _, line := range logs {
		if ca, ok := line.obj["client_addr"].(string); ok {
			counts[ca]++
		}
	}
	if len(logs) != 5 {
		return fmt.Errorf("tunnel closed lines on main proxy: want exactly 5 (one per tunnel), got %d; lines: %v", len(logs), ptLogRawSummary(logs))
	}
	mu.Lock()
	allTokens := append([]string(nil), tokens...)
	obsCopy := make(map[string]*ptServerObs, len(obsByTarget))
	for k, v := range obsByTarget {
		obsCopy[k] = v
	}
	mu.Unlock()
	for target, obs := range obsCopy {
		if ptSameTarget(target, "refused.example:443") {
			continue
		}
		if counts[obs.clientAddr] != 1 {
			return fmt.Errorf("tunnel %s (%s): want exactly 1 tunnel closed line, got %d", target, obs.clientAddr, counts[obs.clientAddr])
		}
	}
	for _, line := range logs {
		if err := ptCheckLogLineLeak(line.raw, allTokens); err != nil {
			return err
		}
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("main proxy far side script: %s", strings.Join(errs, "; "))
	}
	_ = ownAddr
	return nil
}

func ptLogRawSummary(logs []ptLogEntry) []string {
	var out []string
	for _, l := range logs {
		out = append(out, rawSnippet([]byte(l.raw), 160))
	}
	return out
}

func ptLogCaseShutdown(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	const D = 2 * time.Second
	farDone := make(chan struct{}, 1)
	var mu sync.Mutex
	var token string
	var upRecv int64
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			pc.srv.AddErr("read CONNECT: %v", err)
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
			return
		}
		if tok := ptExtractNegotiateToken(req.Joined("Proxy-Authorization")); tok != "" {
			mu.Lock()
			token = tok
			mu.Unlock()
		}
		if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"+ptMarkerDown); err != nil {
			return
		}
		stream := ptStartStream(br)
		data, ok := stream.WaitLen(len(ptMarkerUp), 4*time.Second)
		if !ok {
			pc.srv.AddErr("shutdown tunnel did not receive upload marker")
		}
		_, _, _, _ = stream.Wait(D + ptF + 3*time.Second)
		mu.Lock()
		upRecv = int64(len(data))
		mu.Unlock()
		farDone <- struct{}{}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-drain-timeout", D.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	resp, br, err := ptOpenTunnel(conn, "shutdown.example:443", "X-Log-Sentinel: "+ptHeaderSentine)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	gotDown := make([]byte, len(ptMarkerDown))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(br, gotDown); err != nil {
		return fmt.Errorf("shutdown tunnel read marker: %w", err)
	}
	if _, err := io.WriteString(conn, ptMarkerUp); err != nil {
		return fmt.Errorf("shutdown tunnel write marker: %w", err)
	}
	local, _ := conn.LocalAddr().(*net.TCPAddr)
	if local != nil {
		_ = ptWaitProxyReceived(conn, ptAddrPort(p.Addr), local.Port, 3*time.Second)
	}
	clientAddr := conn.LocalAddr().String()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("signal: %w", err)
	}
	code, err := p.Wait(D + 4*time.Second)
	if err != nil {
		return fmt.Errorf("proxy did not exit at D=2s: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("exit code at D: want 0, got %d", code)
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case <-farDone:
	case <-time.After(3 * time.Second):
		return errors.New("shutdown far side did not finish after D")
	}
	logs := ptTunnelClosedLogs(p.Stderr())
	if len(logs) != 1 {
		return fmt.Errorf("shutdown tunnel: want exactly one tunnel closed line before exit, got %d: %v", len(logs), ptLogRawSummary(logs))
	}
	entry := logs[0]
	if err := ptValidateTunnelLine(entry, clientAddr, "shutdown.example:443", srv.Addr(), false); err != nil {
		return fmt.Errorf("shutdown line: %w", err)
	}
	if got, _ := entry.obj["reason"].(string); got != "shutdown" {
		return fmt.Errorf("shutdown reason: want shutdown, got %q", got)
	}
	mu.Lock()
	gotUpRecv := upRecv
	gotToken := token
	mu.Unlock()
	if err := ptCheckCounts(entry, "shutdown", gotUpRecv, int64(len(ptMarkerUp)), int64(len(gotDown)), int64(len(ptMarkerDown)), false); err != nil {
		return err
	}
	if gotToken == "" {
		return errors.New("shutdown line: no upstream token was captured for the leak check")
	}
	if err := ptCheckLogLineLeak(entry.raw, []string{gotToken}); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("shutdown far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ---------------------------------------------------------------------------
// FEAT-RULE-46 / TUNNEL-4 (T6): the first CONNECT goes over an upstream
// connection opened for it after admission, carrying nothing else before.

type ptRecordRequest struct {
	method   string
	target   string
	token    string
	rawBytes int64
}

type ptRecordConn struct {
	idx       int
	accepted  time.Time
	mu        sync.Mutex
	requests  []ptRecordRequest
	bytesRead int64
}

func runPtRuleTunnel4FreshConnect(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var mu sync.Mutex
	var conns []*ptRecordConn
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		rc := &ptRecordConn{idx: pc.idx, accepted: pc.accepted}
		mu.Lock()
		conns = append(conns, rc)
		mu.Unlock()
		cr := &ptCountingReader{r: pc.conn, n: &rc.bytesRead}
		br := bufio.NewReader(cr)
		for {
			req, err := ReadRequest(br, false)
			if err != nil {
				return
			}
			tok := ""
			if h := req.Joined("Proxy-Authorization"); strings.HasPrefix(h, "Negotiate ") {
				tok = strings.TrimPrefix(h, "Negotiate ")
			}
			mu.Lock()
			rc.requests = append(rc.requests, ptRecordRequest{method: req.Method, target: req.Target, token: tok, rawBytes: rc.bytesRead})
			mu.Unlock()
			switch req.Method {
			case "GET":
				if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK"); err != nil {
					return
				}
			case "CONNECT":
				if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\nPT-T4-BANNER"); err != nil {
					return
				}
				time.Sleep(2 * time.Second)
				return
			default:
				_, _ = io.WriteString(pc.conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				return
			}
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-idle-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := io.WriteString(conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		return fmt.Errorf("write GET: %w", err)
	}
	br := bufio.NewReader(conn)
	getResp, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("read GET response: %w", err)
	}
	if getResp.StatusCode != 200 || string(getResp.Body) != "OK" {
		return fmt.Errorf("GET response: want 200 OK, got %d %q", getResp.StatusCode, string(getResp.Body))
	}
	// Leave time for any kept idle upstream connection to be visibly old.
	time.Sleep(1500 * time.Millisecond)
	tConnect := time.Now()
	if err := ptWriteConnect(conn, "example.com:443"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	connectResp, err := ReadResponse(br, true)
	if err != nil {
		return fmt.Errorf("read CONNECT response: %w", err)
	}
	if connectResp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", connectResp.StatusCode)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	banner := make([]byte, len("PT-T4-BANNER"))
	if _, err := io.ReadFull(br, banner); err != nil || string(banner) != "PT-T4-BANNER" {
		return fmt.Errorf("CONNECT tunnel banner: got %q err %v", string(banner), err)
	}
	mu.Lock()
	defer mu.Unlock()
	var connectConn *ptRecordConn
	var connectConnReqIndex int
	for _, rc := range conns {
		for i, req := range rc.requests {
			if req.method == "CONNECT" {
				connectConn, connectConnReqIndex = rc, i
			}
		}
	}
	if connectConn == nil {
		return errors.New("upstream saw no CONNECT")
	}
	if connectConnReqIndex != 0 {
		return fmt.Errorf("first CONNECT used an upstream connection that carried %d earlier request(s) (first: %s %s); TUNNEL-4 requires a connection opened for this CONNECT",
			connectConnReqIndex, connectConn.requests[0].method, connectConn.requests[0].target)
	}
	if connectConn.accepted.Before(tConnect.Add(-ptTol)) {
		return fmt.Errorf("upstream connection carrying CONNECT was opened %s before the client sent CONNECT (want after admission, not an old kept connection)",
			tConnect.Sub(connectConn.accepted).Round(time.Millisecond))
	}
	if !ptSameTarget(connectConn.requests[0].target, "example.com:443") {
		return fmt.Errorf("upstream CONNECT target %q, want example.com:443 (host case and leading zeros of port free)", connectConn.requests[0].target)
	}
	return nil
}

type ptCountingReader struct {
	r  io.Reader
	n  *int64
	mu sync.Mutex
}

func (c *ptCountingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.mu.Lock()
	atomic.AddInt64(c.n, int64(n))
	c.mu.Unlock()
	return n, err
}

// ---------------------------------------------------------------------------
// FEAT-RULE-47 / TUNNEL-7 (T7): at most two CONNECTs, the second with another
// token, 407 twice refused with the 407 row, and no retry after a close.

func ptTokenFromRequest(req *Message) ([]byte, string, error) {
	h := req.Joined("Proxy-Authorization")
	if h == "" {
		return nil, "", errors.New("CONNECT has no Proxy-Authorization token")
	}
	parts := strings.Fields(h)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Negotiate") {
		return nil, "", fmt.Errorf("Proxy-Authorization %q, want Negotiate <base64>", h)
	}
	raw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, parts[1], fmt.Errorf("token base64: %w", err)
	}
	if len(raw) == 0 {
		return nil, parts[1], errors.New("token is empty")
	}
	return raw, parts[1], nil
}

func runPtRuleTunnel7(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var failures []error
	if err := ptTunnel7ChallengeOnce(ctx, cc, k); err != nil {
		failures = append(failures, fmt.Errorf("407-then-200: %w", err))
	}
	if err := ptTunnel7ChallengeTwice(ctx, cc, k); err != nil {
		failures = append(failures, fmt.Errorf("407-twice: %w", err))
	}
	if err := ptTunnel7CloseNoAnswer(ctx, cc, k); err != nil {
		failures = append(failures, fmt.Errorf("close-without-answer: %w", err))
	}
	return errors.Join(failures...)
}

func ptCheckConnectTokens(tokens [][]byte, rawTokens, parseErrs []string, label string) error {
	if len(tokens) != 2 {
		return fmt.Errorf("%s: upstream saw %d CONNECT(s), want exactly 2", label, len(tokens))
	}
	for i := 0; i < 2; i++ {
		if i < len(parseErrs) && parseErrs[i] != "" {
			return fmt.Errorf("%s: CONNECT #%d token: %s", label, i+1, parseErrs[i])
		}
		if len(tokens[i]) == 0 {
			raw := ""
			if i < len(rawTokens) {
				raw = rawTokens[i]
			}
			return fmt.Errorf("%s: CONNECT #%d has no token (raw %q); both CONNECTs must carry a token", label, i+1, raw)
		}
	}
	if bytes.Equal(tokens[0], tokens[1]) {
		return fmt.Errorf("%s: second CONNECT repeated the same token bytes as the first (%q); TUNNEL-7 requires another authenticator", label, rawTokens[1])
	}
	return nil
}

func ptTunnel7ChallengeOnce(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	var asks atomic.Int32
	var mu sync.Mutex
	var tokens [][]byte
	var rawTokens []string
	var parseErrs []string
	var connIDs []int
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		for {
			req, err := ReadRequest(br, true)
			if err != nil {
				return
			}
			if req.Method != "CONNECT" {
				pc.srv.AddErr("method %q, want CONNECT", req.Method)
				return
			}
			rawTok, rawB64, terr := ptTokenFromRequest(req)
			n := asks.Add(1)
			perr := ""
			if terr != nil {
				perr = terr.Error()
			}
			mu.Lock()
			tokens = append(tokens, rawTok)
			rawTokens = append(rawTokens, rawB64)
			parseErrs = append(parseErrs, perr)
			connIDs = append(connIDs, pc.idx)
			mu.Unlock()
			if n == 1 {
				if _, err := io.WriteString(pc.conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"); err != nil {
					return
				}
				continue
			}
			if n == 2 {
				if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\nPT-T7-TUNNEL-BANNER"); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, br)
				return
			}
			pc.srv.AddErr("third CONNECT sent (TUNNEL-7 allows at most two)")
			_, _ = io.WriteString(pc.conn, "HTTP/1.1 500 Third\r\nContent-Length: 0\r\n\r\n")
			return
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-idle-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	if err := ptWriteConnect(conn, "example.com:443"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, true)
	if err != nil {
		return fmt.Errorf("read final CONNECT response: %w", err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("after 407 then 200: client got status %d (Proxy-Status %q), want tunnel 200",
			resp.StatusCode, ruleHeaderJoined(resp.Fields, "Proxy-Status"))
	}
	if len(resp.Values("Proxy-Authenticate")) > 0 || len(resp.Values("Proxy-Authentication-Info")) > 0 {
		return fmt.Errorf("client 200 contains upstream auth field: %q %q",
			resp.Joined("Proxy-Authenticate"), resp.Joined("Proxy-Authentication-Info"))
	}
	banner := make([]byte, len("PT-T7-TUNNEL-BANNER"))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(br, banner); err != nil || string(banner) != "PT-T7-TUNNEL-BANNER" {
		return fmt.Errorf("tunnel banner after 200: got %q err %v", string(banner), err)
	}
	mu.Lock()
	gotTokens := append([][]byte(nil), tokens...)
	gotRaw := append([]string(nil), rawTokens...)
	gotParse := append([]string(nil), parseErrs...)
	mu.Unlock()
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	if err := ptCheckConnectTokens(gotTokens, gotRaw, gotParse, "407 then 200"); err != nil {
		return err
	}
	_ = connIDs
	return nil
}

func ptTunnel7ChallengeTwice(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	var asks atomic.Int32
	var mu sync.Mutex
	var tokens [][]byte
	var rawTokens []string
	var parseErrs []string
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		for {
			req, err := ReadRequest(br, true)
			if err != nil {
				return
			}
			if req.Method != "CONNECT" {
				pc.srv.AddErr("method %q, want CONNECT", req.Method)
				return
			}
			tok, rawB64, terr := ptTokenFromRequest(req)
			perr := ""
			if terr != nil {
				perr = terr.Error()
			}
			n := asks.Add(1)
			mu.Lock()
			tokens = append(tokens, tok)
			rawTokens = append(rawTokens, rawB64)
			parseErrs = append(parseErrs, perr)
			mu.Unlock()
			if n <= 2 {
				if _, err := io.WriteString(pc.conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"); err != nil {
					return
				}
				continue
			}
			_, _ = io.WriteString(pc.conn, "HTTP/1.1 500 Third\r\nContent-Length: 0\r\n\r\n")
			return
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-idle-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	if err := ptWriteConnect(conn, "example.com:443"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	final, raw, err := ptReadClosedFinal(conn, 5*time.Second)
	if err != nil {
		return err
	}
	if final.status != 502 {
		return fmt.Errorf("407 twice: status want 502, got %d; raw %s", final.status, rawSnippet(raw, 512))
	}
	members := ptProxyStatusMembers(final.fields)
	if len(members) == 0 {
		return fmt.Errorf("407 twice: 502 has no Proxy-Status; raw %s", rawSnippet(raw, 512))
	}
	last, perr := ptParseStatusMember(members[len(members)-1])
	if perr != nil || !strings.EqualFold(last.name, "spnego-proxy") {
		return fmt.Errorf("407 twice: last Proxy-Status member %q is not spnego-proxy", members[len(members)-1])
	}
	if last.params["error"] != "proxy_internal_error" || last.params["received-status"] != "407" {
		return fmt.Errorf("407 twice: last Proxy-Status member %q, want error=proxy_internal_error and received-status=407", members[len(members)-1])
	}
	if len(ruleHeaderValues(final.fields, "Proxy-Authenticate")) > 0 || len(ruleHeaderValues(final.fields, "Proxy-Authentication-Info")) > 0 {
		return fmt.Errorf("407 twice: client 502 carries Proxy-Authenticate/Proxy-Authentication-Info %q %q",
			ruleHeaderJoined(final.fields, "Proxy-Authenticate"), ruleHeaderJoined(final.fields, "Proxy-Authentication-Info"))
	}
	time.Sleep(400 * time.Millisecond)
	if got := asks.Load(); got != 2 {
		return fmt.Errorf("407 twice: upstream saw %d CONNECT(s), want exactly 2 (no third)", got)
	}
	mu.Lock()
	gotTokens := append([][]byte(nil), tokens...)
	gotRaw := append([]string(nil), rawTokens...)
	gotParse := append([]string(nil), parseErrs...)
	mu.Unlock()
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("407 twice far side script: %s", strings.Join(errs, "; "))
	}
	return ptCheckConnectTokens(gotTokens, gotRaw, gotParse, "407 twice")
}

func ptTunnel7CloseNoAnswer(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	var asks atomic.Int32
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			return
		}
		if req.Method != "CONNECT" {
			pc.srv.AddErr("method %q, want CONNECT", req.Method)
		}
		asks.Add(1)
		// Close normally without any answer.
		_ = pc.raw.Close()
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-idle-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	if err := ptWriteConnect(conn, "example.com:443"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	final, raw, err := ptReadClosedFinal(conn, 5*time.Second)
	if err != nil {
		return err
	}
	if final.status != 502 || !hasProxyStatusError(final.fields, "connection_terminated") {
		return fmt.Errorf("upstream closed without an answer: want 502 connection_terminated, got status %d Proxy-Status %q; raw %s",
			final.status, ruleHeaderJoined(final.fields, "Proxy-Status"), rawSnippet(raw, 512))
	}
	time.Sleep(400 * time.Millisecond)
	if got := asks.Load(); got != 1 {
		return fmt.Errorf("upstream closed without an answer: upstream saw %d CONNECT(s), want exactly 1 (no second CONNECT after a lost answer)",
			got)
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("far side script: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ---------------------------------------------------------------------------
// FEAT-RULE-48 / TUNNEL-9 (T8): the upstream's 403 is passed on with the
// proxy's received-status member last (unless Connection names Proxy-Status),
// and the proxy's own 403 differs.

func runPtRuleTunnel9PassedOn(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var mu sync.Mutex
	var targets []string
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		for {
			req, err := ReadRequest(br, true)
			if err != nil {
				return
			}
			if req.Method != "CONNECT" {
				pc.srv.AddErr("method %q, want CONNECT", req.Method)
				return
			}
			mu.Lock()
			targets = append(targets, req.Target)
			mu.Unlock()
			if ptSameTarget(req.Target, "members.example:443") {
				_, err = io.WriteString(pc.conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nProxy-Status: upstream-a; error=policy\r\nProxy-Status: upstream-b\r\nConnection: close\r\n\r\ndeny")
			} else if ptSameTarget(req.Target, "hop.example:443") {
				_, err = io.WriteString(pc.conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nConnection: Proxy-Status, close\r\nProxy-Status: upstream-a; error=policy, upstream-b\r\n\r\ndeny")
			} else {
				_, err = io.WriteString(pc.conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny")
			}
			if err != nil {
				return
			}
			return
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, "-connect-ports", "443", "-idle-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	request := func(target string) (*Message, error) {
		conn, err := ptDialProxy(ctx, p.Addr)
		if err != nil {
			return nil, fmt.Errorf("dial proxy: %w", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := ptWriteConnect(conn, target); err != nil {
			return nil, fmt.Errorf("write CONNECT: %w", err)
		}
		resp, err := ReadResponse(bufio.NewReader(conn), true)
		if err != nil {
			return nil, fmt.Errorf("read CONNECT response: %w", err)
		}
		return resp, nil
	}
	var failures []error
	{
		resp, err := request("members.example:443")
		if err != nil {
			failures = append(failures, fmt.Errorf("members: %w", err))
		} else if resp.StatusCode != 403 {
			failures = append(failures, fmt.Errorf("members: status want 403, got %d", resp.StatusCode))
		} else {
			members := ptProxyStatusMembers(resp.Fields)
			if len(members) != 3 {
				failures = append(failures, fmt.Errorf("members: want 2 upstream Proxy-Status members + own last member, got %v", members))
			} else {
				first, e1 := ptParseStatusMember(members[0])
				second, e2 := ptParseStatusMember(members[1])
				last, e3 := ptParseStatusMember(members[2])
				if e1 != nil || e2 != nil || e3 != nil || !strings.EqualFold(first.name, "upstream-a") || first.params["error"] != "policy" || !strings.EqualFold(second.name, "upstream-b") {
					failures = append(failures, fmt.Errorf("members: upstream members/order not preserved: got %v", members))
				} else if !strings.EqualFold(last.name, "spnego-proxy") || last.params["received-status"] != "403" || last.params["error"] != "" {
					failures = append(failures, fmt.Errorf("members: last Proxy-Status member %q, want spnego-proxy; received-status=403 and no error", members[2]))
				}
			}
		}
	}
	{
		resp, err := request("hop.example:443")
		if err != nil {
			failures = append(failures, fmt.Errorf("hop: %w", err))
		} else if resp.StatusCode != 403 {
			failures = append(failures, fmt.Errorf("hop: status want 403, got %d", resp.StatusCode))
		} else {
			members := ptProxyStatusMembers(resp.Fields)
			if len(members) != 1 {
				failures = append(failures, fmt.Errorf("hop: Connection named Proxy-Status, so upstream members must be removed; got %v", members))
			} else {
				last, perr := ptParseStatusMember(members[0])
				if perr != nil || !strings.EqualFold(last.name, "spnego-proxy") || last.params["received-status"] != "403" || last.params["error"] != "" {
					failures = append(failures, fmt.Errorf("hop: last Proxy-Status member %q, want only spnego-proxy; received-status=403 and no error", members[0]))
				}
			}
		}
	}
	{
		resp, err := request("example.com:25")
		if err != nil {
			failures = append(failures, fmt.Errorf("own-403: %w", err))
		} else if resp.StatusCode != 403 {
			failures = append(failures, fmt.Errorf("own-403: status want 403, got %d", resp.StatusCode))
		} else {
			members := ptProxyStatusMembers(resp.Fields)
			if len(members) == 0 {
				failures = append(failures, errors.New("own-403: no Proxy-Status member"))
			} else {
				last, perr := ptParseStatusMember(members[len(members)-1])
				if perr != nil || !strings.EqualFold(last.name, "spnego-proxy") {
					failures = append(failures, fmt.Errorf("own-403: last Proxy-Status member %q is not spnego-proxy", members[len(members)-1]))
				} else if last.params["error"] != "http_request_denied" {
					failures = append(failures, fmt.Errorf("own-403: last member %q, want an error (http_request_denied), distinct from received-status-only upstream refusal", members[len(members)-1]))
				}
			}
		}
	}
	mu.Lock()
	for _, t := range targets {
		if ptSameTarget(t, "example.com:25") {
			mu.Unlock()
			return errors.Join(append(failures, errors.New("own-403: proxy contacted upstream for a port not in -connect-ports"))...)
		}
	}
	mu.Unlock()
	if errs := srv.Errors(); len(errs) > 0 {
		failures = append(failures, fmt.Errorf("far side script: %s", strings.Join(errs, "; ")))
	}
	return errors.Join(failures...)
}

// ---------------------------------------------------------------------------
// Tests for the promise case helpers that need no KDC or process.

func init() {
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-15-reset", Catalogue: "FEAT-RULE-40", Parallel: true,
		Catches: "ends a cut open tunnel with FIN instead of ECONNRESET in either direction or on plain/TLS 1.3 links, or closes it before the tolerance of the far-side abort",
		Run:     runPtRuleTunnel15,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-16-idle", Catalogue: "FEAT-RULE-41", Parallel: true,
		Catches: "ends an idle tunnel at -idle-timeout with FIN, resets a side before T-1s or after T+F+1s",
		Run:     runPtRuleTunnel16Idle,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-16-progress", Catalogue: "FEAT-RULE-41", Parallel: true,
		Catches: "closes a tunnel while progress continues in either direction, or judges one side's reset by the other side's deadline",
		Run:     runPtRuleTunnel16Progress,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-16-blocked", Catalogue: "FEAT-RULE-41", Parallel: true,
		Catches: "cuts a blocked write before T, keeps it past T+F+1s, fails to show the write blocked, lacks reverse progress, misreads transport queues, or delivers a byte after T",
		Run:     runPtRuleTunnel16Blocked,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-16-discard", Catalogue: "FEAT-RULE-41", Parallel: true,
		Catches: "delivers a byte discarded at T later, fails to deliver the post-T marker stimulus, or accepts EOF instead of reset",
		Run:     runPtRuleTunnel16Discard,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-17-drain-reset", Catalogue: "FEAT-RULE-42", Parallel: true,
		Catches: "does not reset open tunnels and exit at -drain-timeout, treats drain-timeout 0/negative as no limit, or refuses a CONNECT admitted before SIGTERM",
		Run:     runPtRuleTunnel17,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-6-setup-timeout", Catalogue: "FEAT-RULE-43", Parallel: true,
		Catches: "lacks -tunnel-setup-timeout or its 10m default, lets endless 103s or a 407 restart S, names 407 instead of the S timeout, counts max-conns queue time, fails during KDC wait, or does not switch S off at 0",
		Run:     runPtRuleTunnel6Setup,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-19-max-conns-half", Catalogue: "FEAT-RULE-44", Parallel: true,
		Catches: "serves a third CONNECT while two tunnels (one half-closed) hold -max-conns 2 places, frees a place at a half-close, or fails to serve after a place is free",
		Run:     runPtRuleTunnel19,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-20-log-line", Catalogue: "FEAT-RULE-45", Parallel: true,
		Catches: "writes no, duplicate, wrong-level or wrong-field tunnel closed line for any of the six reasons, wrong completed byte counts, out-of-bounds cut counts, or a line for a refused CONNECT",
		Run:     runPtRuleTunnel20,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-4-fresh-upstream", Catalogue: "FEAT-RULE-46", Parallel: true,
		Catches: "sends the first CONNECT over an upstream connection kept from a preceding GET or opened before the CONNECT, or over a connection carrying anything else first",
		Run:     runPtRuleTunnel4FreshConnect,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-7-challenge-retry", Catalogue: "FEAT-RULE-47", Parallel: true,
		Catches: "declines a 407, repeats the same token, sends a third CONNECT, leaks Proxy-Authenticate to the client, names the wrong error on 407 twice, or retries after an upstream close without answer",
		Run:     runPtRuleTunnel7,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-9-passed-refusal", Catalogue: "FEAT-RULE-48", Parallel: true,
		Catches: "omits or misplaces the last spnego-proxy received-status=403 Proxy-Status member, drops upstream members, keeps members named by Connection, or marks its own port 403 like a passed-on upstream 403",
		Run:     runPtRuleTunnel9PassedOn,
	})
}
