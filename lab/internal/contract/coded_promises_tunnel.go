package contract

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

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
	errs      []string // about the proxy
	voids     []string // about the script
}

func ptStartServer(tlsConf *tls.Config, handler func(*ptConn)) (*ptServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, notMeasured("start the far side: %w", err)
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
			select {
			case <-s.closed: // Close has swept the connections already
				s.mu.Unlock()
				_ = tc.Close()
				return
			default:
			}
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

// AddVoid records a failure of the script itself, which says nothing about the
// proxy.
func (s *ptServer) AddVoid(format string, args ...any) {
	s.mu.Lock()
	s.voids = append(s.voids, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

// verdict is the error of what the script saw.
func (s *ptServer) verdict() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case len(s.errs) > 0:
		return fmt.Errorf("far side: %s", strings.Join(s.errs, "; "))
	case len(s.voids) > 0:
		return notMeasured("far side: %s", strings.Join(s.voids, "; "))
	}
	return nil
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
	final, err := closedFinal(raw, endErr, timedOut)
	return final, raw, err
}

// ptReadRefusal reads a refusal and the end of the connection behind it, and
// returns when its header section was complete.
func ptReadRefusal(conn net.Conn, timeout time.Duration) (rawHTTPResponse, time.Time, error) {
	rc := &recordConn{Conn: conn}
	_, _, at, err := ptReadFinalHead(rc, timeout)
	if err != nil {
		return rawHTTPResponse{}, at, err
	}
	_, endErr, timedOut := readAllFrom(conn, rc, 3*time.Second)
	final, err := closedFinal(rc.Bytes(), endErr, timedOut)
	return final, at, err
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
	// Direct mode is one of the links here. FEAT-RULE-6 accepts a FIN there,
	// because it judges older versions of the proxy on the rest.
	runs := map[string]func() error{}
	for _, link := range []string{"plain", "tls13", "direct"} {
		for _, dir := range []string{"far-aborts", "client-aborts"} {
			runs[link+"/"+dir] = func() error { return ptTunnel15Sub(ctx, cc, k, fx, link, dir) }
		}
		if link != "direct" {
			runs[link+"/normal-end-passed"] = func() error { return ptTunnel15NormalEndSub(ctx, cc, k, fx, link) }
		}
	}
	runs["held/room"] = func() error { return abortedWhileHeld(ctx, cc, "client", true) }
	runs["held/no-room"] = func() error { return abortedWhileHeld(ctx, cc, "far", false) }
	return together(runs)
}

// together runs parts of a case that share nothing, and joins their errors.
func together(runs map[string]func() error) error {
	names := slices.Sorted(maps.Keys(runs))
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() {
			if err := runs[name](); err != nil {
				errs[i] = fmt.Errorf("%s: %w", name, err)
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

func ptPayloadEvidence(label string, got, want []byte) error {
	if !bytes.HasPrefix(want, got) {
		return fmt.Errorf("%s: received bytes are not a prefix of what was sent: got %s, want a prefix of %s",
			label, rawSnippet(got, 128), rawSnippet(want, 128))
	}
	if len(got) != len(want) {
		return notMeasured("%s: receiver saw %d of %d provably sent bytes before the reset", label, len(got), len(want))
	}
	return nil
}

func ptTunnel15Sub(ctx context.Context, cc *CaseContext, k *env.KDC, fx *tlsFixtures, link, dir string) error {
	var tlsConf *tls.Config
	if link == "tls13" {
		tlsConf = ptNewTLS13Server(fx)
	}
	var payload = []byte("PT-T15-" + strings.ToUpper(dir) + "-0123456789ABCDEF")
	ready := make(chan struct{})
	type farResult struct {
		data   []byte
		endErr error
		at     time.Time
		script string
	}
	farCh := make(chan farResult, 1)
	resetCh := make(chan time.Time, 1)
	srv, err := ptStartServer(tlsConf, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		if link != "direct" {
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
		}
		if dir == "far-aborts" {
			select {
			case <-ready:
			case <-time.After(3 * time.Second):
				pc.srv.AddVoid("client did not become ready")
				return
			}
			if _, err := pc.conn.Write(payload); err != nil {
				pc.srv.AddErr("write tunnel payload: %v", err)
				return
			}
			if err := ptWaitFarProxyReceived(pc, 3*time.Second); err != nil {
				pc.srv.AddVoid("proxy did not receive far-side payload: %v", err)
				return
			}
			at := time.Now()
			pc.Reset()
			resetCh <- at
			return
		}
		stream := ptStartStream(br)
		data, rerr, at, _ := stream.Wait(12 * time.Second)
		farCh <- farResult{data: data, endErr: rerr, at: at}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	target := "example.com:443"
	flags := []string{"-connect-ports", "*", "-idle-timeout", "30s"}
	switch link {
	case "direct":
		target = srv.Addr()
		flags = append(flags, "-noproxy", "*")
	case "tls13":
		flags = append(flags, "-upstream-tls", "-upstream-ca", fx.caFile)
	}
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	// A reset during dial precedes the CONNECT and says nothing about
	// the scripted abort. Retry the handshake once. Never replay a request
	// or ignore a proxy that keeps rejecting connections.
	if ptIsReset(err) {
		conn, err = ptDialProxy(ctx, p.Addr)
	}
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	resp, br, err := ptOpenTunnel(conn, target)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	if dir == "far-aborts" {
		stream := ptStartStream(br)
		close(ready)
		data, rerr, at, timedOut := stream.Wait(ptF + 4*time.Second)
		if timedOut {
			return fmt.Errorf("client connection stayed open 9s after far side reset; got bytes %s", rawSnippet(data, 128))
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
			if err := srv.verdict(); err != nil {
				return err
			}
			return notMeasured("far side recorded no reset time before the client reset")
		}
		if rAt.IsZero() {
			return notMeasured("far side recorded no reset time before the client reset")
		}
		if at.Sub(rAt) > ptF+ptTol {
			return fmt.Errorf("client reset came %s after far-side reset, want at once or within F=5s", at.Sub(rAt).Round(time.Millisecond))
		}
		if err := srv.verdict(); err != nil {
			return err
		}
		return nil
	}
	// Client aborts: far side reads all the time.
	if _, err := conn.Write(payload); err != nil {
		return notMeasured("write client payload: %v", err)
	}
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return errors.New("client has no local TCP address")
	}
	if err := ptWaitProxyReceived(conn, ptAddrPort(p.Addr), local.Port, 3*time.Second); err != nil {
		return notMeasured("proxy did not receive client payload: %v", err)
	}
	abortAt := time.Now()
	closeRuleReset(conn)
	var res farResult
	select {
	case res = <-farCh:
	case <-time.After(ptF + 2*ptTol):
		return errors.New("far side stayed open for 7s after the client reset")
	}
	if res.script != "" {
		return notMeasured("far side script: %s", res.script)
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
		return notMeasured("far side recorded no reset time")
	}
	if res.at.Sub(abortAt) > ptF+ptTol {
		return fmt.Errorf("far side reset came %s after client reset, want at once or within F=5s", res.at.Sub(abortAt).Round(time.Millisecond))
	}
	if err := srv.verdict(); err != nil {
		return err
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
			pc.srv.AddVoid("client did not trigger abort after normal end")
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
	if err := srv.verdict(); err != nil {
		return err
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
		return together(map[string]func() error{
			"idle-silence/plain": func() error { return ptTunnel16IdleSub(ctx, cc, k, fx, "plain") },
			"idle-silence/tls13": func() error { return ptTunnel16IdleSub(ctx, cc, k, fx, "tls13") },
		})
	})
}

func runPtRuleTunnel16Progress(ctx context.Context, cc *CaseContext) error {
	return ptTunnel16Env(ctx, cc, func(k *env.KDC, fx *tlsFixtures) error {
		return together(map[string]func() error{
			"progress-keeps-idle/far":    func() error { return ptTunnel16ProgressSub(ctx, cc, k, "far") },
			"progress-keeps-idle/client": func() error { return ptTunnel16ProgressSub(ctx, cc, k, "client") },
		})
	})
}

func ptTunnel16IdleSub(ctx context.Context, cc *CaseContext, k *env.KDC, fx *tlsFixtures, link string) error {
	var tlsConf *tls.Config
	if link == "tls13" {
		tlsConf = ptNewTLS13Server(fx)
	}
	type farResult struct {
		data     []byte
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
		data, rerr, at, timedOut := stream.Wait(11 * time.Second)
		farCh <- farResult{data: data, err: rerr, at: at, timedOut: timedOut}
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
		return wireFailure("client received unexpected tunnel bytes %s", rawSnippet(data, 128))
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
		if len(res.data) != 0 {
			return wireFailure("idle far side received %d unexpected bytes", len(res.data))
		}
		if res.timedOut || res.at.IsZero() {
			return notMeasured("far side did not observe a reset within its T+F+1s deadline")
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
	if err := srv.verdict(); err != nil {
		return err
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
			data, rerr, at, timedOut := stream.Wait(T + ptF + 4*time.Second)
			farCh <- farResult{data: data, err: rerr, at: at, timedOut: timedOut}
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
		_, rerr := br.ReadByte()
		if rerr == nil {
			return wireFailure("far->client progress: client received extra data")
		}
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
			if len(res.data) != 0 {
				return wireFailure("far->client progress: far side received %d unexpected bytes", len(res.data))
			}
			if res.timedOut || res.at.IsZero() {
				return notMeasured("far->client progress: far side did not end within its own deadline")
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
		if err := srv.verdict(); err != nil {
			return err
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
		return notMeasured("client->far progress: far side did not receive all upload progress")
	}
	lastProgress = farReadAt
	_ = conn.SetReadDeadline(time.Now().Add(lastProgress.Add(T+ptF+ptTol).Sub(time.Now()) + 2*time.Second))
	_, rerr := br.ReadByte()
	if rerr == nil {
		return wireFailure("client->far progress: client received unexpected data")
	}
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
			return notMeasured("client->far progress: far side did not end within its own deadline")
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
	if err := srv.verdict(); err != nil {
		return err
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
	return together(map[string]func() error{
		"open-tunnel/D=2s":               func() error { return ptTunnel17OpenTunnelDrain(ctx, cc, k) },
		"open-tunnel/D=0":                func() error { return ptTunnel17ZeroDrain(ctx, cc, k, "0") },
		"open-tunnel/D=-1s":              func() error { return ptTunnel17ZeroDrain(ctx, cc, k, "-1s") },
		"admitted-CONNECT-before-signal": func() error { return ptTunnel17AdmittedConnect(ctx, cc, k) },
	})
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
				pc.srv.AddVoid("test did not release 200")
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
	case <-time.After(10 * time.Second):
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
		if err := srv.verdict(); err != nil {
			return err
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
	if err := srv.verdict(); err != nil {
		return err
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
	return together(map[string]func() error{
		"interim-103s-forever": func() error { return ptTunnel6InterimSub(ctx, cc, k) },
		"after-first-407":      func() error { return ptTunnel6After407Sub(ctx, cc, k) },
		"while-waiting-for-KDC": func() error {
			frozen, err := startFreshKDC(ctx) // it stands still in between
			if err != nil {
				return err
			}
			defer frozen.Stop()
			return ptTunnel6KDCWaitSub(ctx, cc, frozen)
		},
		"idle-before-CONNECT":  func() error { return ptTunnel6IdleSub(ctx, cc, k) },
		"connection-attempt":   func() error { return ptTunnel6DialSub(ctx, cc, k) },
		"disabled-by-0":        func() error { return ptTunnel6DisabledSub(ctx, cc, k) },
		"default-10m-usage":    func() error { return ptTunnel6DefaultUsage(ctx, cc) },
		"max-conns-queue-time": func() error { return ptTunnel6QueueSub(ctx, cc, k) },
	})
}

// ptTunnel6IdleSub sends its CONNECT when more than S has passed since the
// client connected. S starts at the admission.
func ptTunnel6IdleSub(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	const S = 2 * time.Second
	rig, err := newTunnelRig()
	if err != nil {
		return err
	}
	defer rig.close()
	rig.p, err = cc.startProxy(ctx, k, rig.srv.Addr(), nil, "-connect-ports", "443", "-tunnel-setup-timeout", S.String())
	if err != nil {
		return err
	}
	conn, err := ptDialProxy(ctx, rig.p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	if err := sleepCtx(ctx, S+ptTol+300*time.Millisecond); err != nil {
		return err
	}
	if _, err := rig.openOn(conn, "example.com:443"); err != nil {
		return fmt.Errorf("%s after the client connected, with S=%s: %w", S+ptTol+300*time.Millisecond, S, err)
	}
	return rig.srv.verdict()
}

// ptTunnel6DialSub has an upstream proxy that never completes the handshake of
// TCP. C ends the attempt.
func ptTunnel6DialSub(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	const C = time.Second
	silent, err := startConnectTimeoutAddr()
	if err != nil {
		return notMeasured("an address that does not answer: %w", err)
	}
	defer silent.Close()
	p, err := cc.startProxy(ctx, k, silent.Addr(), nil, "-connect-ports", "443", "-dial-timeout", C.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	sent := time.Now()
	if err := ptWriteConnect(conn, "example.com:443"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	final, at, err := ptReadRefusal(conn, C+3*time.Second)
	if err != nil {
		return fmt.Errorf("no refusal after C=%s: %w", C, err)
	}
	if final.status != 504 {
		return fmt.Errorf("status after C=%s: want 504, got %d", C, final.status)
	}
	if took := at.Sub(sent); took > C+ptTol {
		return fmt.Errorf("the 504 came %s after the CONNECT, with C=%s", took.Round(time.Millisecond), C)
	}
	return checkOwnError(final.fields, "connection_timeout")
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
	final, answerAt, err := ptReadRefusal(conn, S+3*time.Second)
	if err != nil {
		return fmt.Errorf("no final answer to CONNECT with 103 every 0.8s after S=2s and R=4s: %w", err)
	}
	if final.status != 504 {
		return fmt.Errorf("status: want 504 after -tunnel-setup-timeout 2s (R=4s, 103 keeps resetting R), got %d; Proxy-Status %q",
			final.status, ruleHeaderJoined(final.fields, "Proxy-Status"))
	}
	if err := checkOwnError(final.fields, "http_response_timeout"); err != nil {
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
	if err := srv.verdict(); err != nil {
		return err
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
	final, answerAt, err := ptReadRefusal(conn, S+5*time.Second)
	if err != nil {
		return fmt.Errorf("no final answer after first 407 and stalled second CONNECT: %w", err)
	}
	if final.status != 504 {
		return fmt.Errorf("status after first 407 then S expiry: want 504, got %d (Proxy-Status %q)",
			final.status, ruleHeaderJoined(final.fields, "Proxy-Status"))
	}
	if err := checkOwnError(final.fields, "http_response_timeout"); err != nil {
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
	if err := srv.verdict(); err != nil {
		return err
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
		return notMeasured("pid of the KDC: %w", err)
	}
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		return notMeasured("freeze lab KDC: %w", err)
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
	final, answerAt, err := ptReadRefusal(conn, S+4*time.Second)
	resume()
	if err != nil {
		return fmt.Errorf("no final answer while waiting for frozen KDC with S=2s: %w", err)
	}
	select {
	case got := <-contact:
		return fmt.Errorf("upstream was contacted (%s) while the request waited for the KDC; want no contact and 504 or early 503 proxy_internal_error", got)
	default:
	}
	if final.status != 504 && final.status != 503 {
		return fmt.Errorf("status while waiting for KDC: want 504 after S or an early 503 proxy_internal_error, got %d (Proxy-Status %q)",
			final.status, ruleHeaderJoined(final.fields, "Proxy-Status"))
	}
	if err := checkOwnError(final.fields, "proxy_internal_error"); err != nil {
		return fmt.Errorf("waiting for a frozen KDC: %w", err)
	}
	if final.status == 503 {
		cc.note("early refusal", checkRow(&Message{StatusCode: final.status, Fields: final.fields}, 503, time.Second, ""))
	} else if len(ruleHeaderValues(final.fields, "Retry-After")) != 0 {
		return wireFailure("504 with Retry-After")
	}
	if final.status == 504 {
		if answerAt.Before(tSend.Add(S-ptTol)) || answerAt.After(tSend.Add(S+ptTol)) {
			return fmt.Errorf("504 arrived %s after CONNECT with S=2s, want S+/-1s", answerAt.Sub(tSend).Round(time.Millisecond))
		}
	} else if answerAt.After(tSend.Add(S + ptTol)) {
		return fmt.Errorf("503 arrived %s after CONNECT: S=2s clearly came first, want 504 proxy_internal_error",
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
	if err := srv.verdict(); err != nil {
		return err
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
	const S = time.Second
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
	// S=1s must not run while the client waits for the max-conns place.
	// Hold past S but release before W-1s (2s) so no 503 is due yet.
	_ = second.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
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
	if err := srv.verdict(); err != nil {
		return err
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
	// Release B before W-1s (2s), so the wait has no 503 due yet.
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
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
	if err := srv.verdict(); err != nil {
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// Helpers for the answers of FEAT-RULE-43 and 47, and the shutdown part of
// FEAT-RULE-45 (coded_promises_log.go).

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

func ptExtractNegotiateToken(auth string) string {
	f := strings.Fields(auth)
	if len(f) == 2 && strings.EqualFold(f[0], "Negotiate") {
		return f[1]
	}
	return ""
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
		data, _, _, _ := stream.Wait(D + ptF + 7*time.Second)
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
	if err := ptCheckLogLineLeak(entry, []string{gotToken}); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := srv.verdict(); err != nil {
		return err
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

func runPtRuleTunnel7(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	var failures []error
	if err := ptTunnel7ChallengeOnce(ctx, cc, k, relay); err != nil {
		failures = append(failures, fmt.Errorf("407-then-200: %w", err))
	}
	if err := ptTunnel7ChallengeTwice(ctx, cc, k, relay); err != nil {
		failures = append(failures, fmt.Errorf("407-twice: %w", err))
	}
	if err := ptTunnel7CloseNoAnswer(ctx, cc, k); err != nil {
		failures = append(failures, fmt.Errorf("close-without-answer: %w", err))
	}
	return errors.Join(failures...)
}

// ptChallenger is an upstream proxy that answers the first CONNECTs with a 407.
type ptChallenger struct {
	*ptServer
	mu   sync.Mutex
	reqs []*Message
}

func (c *ptChallenger) Requests() []*Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*Message(nil), c.reqs...)
}

// ptStartChallenger sends its answers in order. The 407 to the first CONNECT
// comes when the login that this CONNECT waited for is over for certain: within
// 1 s of the end of an attempt nothing is decided (BREAKER-16).
func ptStartChallenger(answers ...string) (*ptChallenger, error) {
	c := &ptChallenger{}
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		for {
			req, err := ReadRequest(br, true)
			if err != nil {
				return
			}
			c.mu.Lock()
			n := len(c.reqs)
			c.reqs = append(c.reqs, req)
			c.mu.Unlock()
			answer := "HTTP/1.1 500 Third\r\nContent-Length: 0\r\n\r\n"
			if n < len(answers) {
				answer = answers[n]
			}
			if n == 0 {
				select {
				case <-pc.srv.closed:
					return
				case <-time.After(attemptSettled):
				}
			}
			if _, err := io.WriteString(pc.conn, answer); err != nil {
				return
			}
			if strings.HasPrefix(answer, "HTTP/1.1 200") {
				_, _ = io.Copy(io.Discard, br)
				return
			}
		}
	})
	if err != nil {
		return nil, err
	}
	c.ptServer = srv
	return c, nil
}

const ptChallenge = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"

// ptCheckSecondTry checks both transmissions of a CONNECT that waited for a
// login. The ticket of that login is as new as a ticket can be, so the second
// token is made from the same one, and the 407 sends nothing to the KDC
// (BREAKER-16, case 2).
func ptCheckSecondTry(ctx context.Context, k *env.KDC, relay *env.KDCProxy, before kdcCount, up *ptChallenger, label string) error {
	seen, err := oneLogin(relay, before, label)
	if err != nil {
		return err
	}
	if n := seen.tgs - before.tgs; n != 1 {
		return fmt.Errorf("%s: %d different TGS requests, want the 1 of the login that the CONNECT waited for and none for the 407", label, n)
	}
	if err := silentKDC(ctx, relay, seen, label); err != nil {
		return err
	}
	tokens, err := twoTransmissions(newTokenBook(k), up.Requests(), "example.com:443", label)
	if err != nil {
		return err
	}
	if tokens[0].Ticket != tokens[1].Ticket {
		return fmt.Errorf("%s: the two tokens were made from two tickets, want the ticket that the CONNECT waited for in both", label)
	}
	return nil
}

func ptTunnel7ChallengeOnce(ctx context.Context, cc *CaseContext, k *env.KDC, relay *env.KDCProxy) error {
	const bannerText = "PT-T7-TUNNEL-BANNER"
	srv, err := ptStartChallenger(ptChallenge, "HTTP/1.1 200 Connection Established\r\n\r\n"+bannerText)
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
	before := countKDC(relay)
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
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
	banner := make([]byte, len(bannerText))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(br, banner); err != nil || string(banner) != bannerText {
		return fmt.Errorf("tunnel banner after 200: got %q err %v", string(banner), err)
	}
	return ptCheckSecondTry(ctx, k, relay, before, srv, "407 then 200")
}

func ptTunnel7ChallengeTwice(ctx context.Context, cc *CaseContext, k *env.KDC, relay *env.KDCProxy) error {
	srv, err := ptStartChallenger(ptChallenge, ptChallenge)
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
	before := countKDC(relay)
	if err := ptWriteConnect(conn, "example.com:443"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	final, raw, err := ptReadClosedFinal(conn, 8*time.Second)
	if err != nil {
		return err
	}
	if final.status != 502 {
		return fmt.Errorf("407 twice: status want 502, got %d; raw %s", final.status, rawSnippet(raw, 512))
	}
	if err := checkReceived407(final.fields); err != nil {
		return fmt.Errorf("407 twice: %w", err)
	}
	if len(ruleHeaderValues(final.fields, "Proxy-Authenticate")) > 0 || len(ruleHeaderValues(final.fields, "Proxy-Authentication-Info")) > 0 {
		return fmt.Errorf("407 twice: client 502 carries Proxy-Authenticate/Proxy-Authentication-Info %q %q",
			ruleHeaderJoined(final.fields, "Proxy-Authenticate"), ruleHeaderJoined(final.fields, "Proxy-Authentication-Info"))
	}
	// A third CONNECT would come soon.
	if err := sleepCtx(ctx, 400*time.Millisecond); err != nil {
		return err
	}
	return ptCheckSecondTry(ctx, k, relay, before, srv, "407 twice")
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
	if final.status != 502 {
		return fmt.Errorf("upstream closed without an answer: status want 502, got %d; raw %s", final.status, rawSnippet(raw, 512))
	}
	if err := checkOwnError(final.fields, "connection_terminated"); err != nil {
		return fmt.Errorf("upstream closed without an answer: %w", err)
	}
	time.Sleep(400 * time.Millisecond)
	if got := asks.Load(); got != 1 {
		return fmt.Errorf("upstream closed without an answer: upstream saw %d CONNECT(s), want exactly 1 (no second CONNECT after a lost answer)",
			got)
	}
	if err := srv.verdict(); err != nil {
		return err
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
	request := func(target string) (final rawHTTPResponse, err error) {
		conn, err := ptDialProxy(ctx, p.Addr)
		if err != nil {
			return final, fmt.Errorf("dial proxy: %w", err)
		}
		defer conn.Close()
		if err := ptWriteConnect(conn, target); err != nil {
			return final, fmt.Errorf("write CONNECT: %w", err)
		}
		final, _, err = ptReadClosedFinal(conn, 5*time.Second)
		return final, err
	}
	// The upstream's content reaches the client whole, in whatever framing.
	checkBody := func(resp rawHTTPResponse) error {
		if got := string(resp.body); got != "deny" {
			return fmt.Errorf("the body of the passed refusal is %q, want the upstream's %q", got, "deny")
		}
		return nil
	}
	var failures []error
	{
		resp, err := request("members.example:443")
		if err != nil {
			failures = append(failures, fmt.Errorf("members: %w", err))
		} else if resp.status != 403 {
			failures = append(failures, fmt.Errorf("members: status want 403, got %d", resp.status))
		} else {
			if err := checkBody(resp); err != nil {
				failures = append(failures, fmt.Errorf("members: %w", err))
			}
			members := ptProxyStatusMembers(resp.fields)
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
		} else if resp.status != 403 {
			failures = append(failures, fmt.Errorf("hop: status want 403, got %d", resp.status))
		} else {
			if err := checkBody(resp); err != nil {
				failures = append(failures, fmt.Errorf("hop: %w", err))
			}
			members := ptProxyStatusMembers(resp.fields)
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
		} else if resp.status != 403 {
			failures = append(failures, fmt.Errorf("own-403: status want 403, got %d", resp.status))
		} else {
			members := ptProxyStatusMembers(resp.fields)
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
	if err := srv.verdict(); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

// ---------------------------------------------------------------------------
// Tests for the promise case helpers that need no KDC or process.

func init() {
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-15-reset", Catalogue: "FEAT-RULE-40", Parallel: true,
		Catches: "ends a cut open tunnel with FIN instead of ECONNRESET in either direction, through a plain or TLS 1.3 upstream or in direct mode, drops what it held, or leaves the living side open",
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
		Catches: "cuts a blocked write before T, lets the other direction run past T or stop before it, resets the silent side before T+F, or keeps either side past T+F+1s",
		Run:     runPtRuleTunnel16Blocked,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-16-discard", Catalogue: "FEAT-RULE-41", Parallel: true,
		Catches: "passes on bytes after T that found no room before, or ends with FIN instead of a reset",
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
		Catches: "writes no, duplicate, wrong-level or wrong-field tunnel closed line for any of the six reasons, counts bytes that it did not pass on, writes a token, payload or a header field, or a line for a refused CONNECT",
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
