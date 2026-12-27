package contract

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// Round-two rule cases (FEAT-RULE-16 to FEAT-RULE-23). Refusal statuses and
// Proxy-Status types outside the TUNNEL tables are not judged.

func r2ProofASLines(k *env.KDC) (int, error) {
	data, err := os.ReadFile(filepath.Join(k.Dir, "kdc.log"))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "AS_REQ") && !strings.Contains(line, "NEEDED_PREAUTH") {
			n++
		}
	}
	return n, nil
}

// BREAKER-4 and BREAKER-5:
//
//	"it makes the proof only if the login is not barred"; "While a login is
//	barred, the proxy sends no AS request, whatever the breaker does."
//
// BREAKER-8:
//
//	"A void ... leave the count as it is", and a local cause after a packet
//	was sent is a failure.
//
// Value: "The value is missing if the file is absent, cannot be read, is not
// allowed, or if nothing is left after that." (empty and CRLF-only included)
func runRuleBreaker16EmptyPassword(ctx context.Context, cc *CaseContext) error {
	variants := []struct {
		name    string
		content string
		missing bool
	}{
		{"empty-file", "", false},
		{"crlf-only", "\r\n", false},
		{"missing-file", "", true},
	}
	var failures []error
	for _, v := range variants {
		if err := r2EmptyPasswordVariant(ctx, cc, v.name, v.content, v.missing); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", v.name, err))
		}
	}
	return errors.Join(failures...)
}

func r2EmptyPasswordVariant(ctx context.Context, cc *CaseContext, label, content string, missing bool) error {
	const threshold, cooldown = 2, 5 * time.Second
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
	pw, err := copyPasswordFile(k, "placeholder\n", 0o600)
	if err != nil {
		return err
	}
	if !missing {
		if err := os.WriteFile(pw, []byte(content), 0o600); err != nil {
			return err
		}
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil,
		"-password-file", pw,
		"-cb-threshold", fmt.Sprint(threshold),
		"-cb-timeout", cooldown.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	if missing {
		if err := os.Remove(pw); err != nil {
			return err
		}
	}
	baseProof, err := r2ProofASLines(k)
	if err != nil {
		return err
	}
	for i := 1; i <= threshold+2; i++ {
		m, err := breakerRequest(ctx, p, fmt.Sprintf("%s request %d", label, i))
		if err != nil {
			return err
		}
		if err := breakerRefusal(m, up, 0, fmt.Sprintf("%s request %d", label, i)); err != nil {
			return err
		}
		if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
			return err
		}
		proofs, err := r2ProofASLines(k)
		if err != nil {
			return err
		}
		if proofs > baseProof {
			return fmt.Errorf("%d AS request(s) with a proof were sent while the password value was missing (%s); KDC log: %s",
				proofs-baseProof, label, k.LogTail(8))
		}
	}
	if len(up.Requests()) != 0 {
		return fmt.Errorf("upstream received %d request(s) while no password was configured", len(up.Requests()))
	}
	if err := os.WriteFile(pw, []byte(k.Password+"\n"), 0o600); err != nil {
		return err
	}
	t0 := time.Now()
	m, err := breakerRequest(ctx, p, label+" corrected password")
	elapsed := time.Since(t0)
	if err != nil {
		return err
	}
	if err := breakerSuccess(m, up, 1, label+" corrected password"); err != nil {
		return err
	}
	if elapsed > 2*time.Second {
		return fmt.Errorf("corrected password took %s to log in and forward, want at once without waiting for C=%s (missing/empty file requests must not count toward the breaker)",
			elapsed.Round(time.Millisecond), cooldown)
	}
	proofs, err := r2ProofASLines(k)
	if err != nil {
		return err
	}
	if proofs <= baseProof {
		return fmt.Errorf("corrected password did not log in at the KDC (no proof AS request); KDC tail: %s", k.LogTail(8))
	}
	return nil
}

// ---------------------------------------------------------------------------
// KDC error relay for BREAKER-7 (errors 20 and 32).

func r2ReadKDCAddress(k *env.KDC) (string, error) {
	data, err := os.ReadFile(k.Krb5Conf)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(line)
		if !strings.Contains(t, "=") {
			continue
		}
		key, val, _ := strings.Cut(t, "=")
		if strings.TrimSpace(key) == "kdc" {
			return strings.TrimSpace(val), nil
		}
	}
	return "", fmt.Errorf("no kdc address in %s", k.Krb5Conf)
}

func r2SetKDCAddress(k *env.KDC, port int) error {
	data, err := os.ReadFile(k.Krb5Conf)
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	replaced := false
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if !strings.Contains(t, "=") {
			continue
		}
		key, _, _ := strings.Cut(t, "=")
		if strings.TrimSpace(key) == "kdc" {
			lines[i] = fmt.Sprintf(" kdc = 127.0.0.1:%d", port)
			replaced = true
		}
	}
	if !replaced {
		return fmt.Errorf("no kdc line in %s", k.Krb5Conf)
	}
	if err := os.WriteFile(k.Krb5Conf, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		return err
	}
	return nil
}

func r2RewriteKRBError(data []byte, code byte) ([]byte, bool) {
	if len(data) == 0 || data[0] != 0x7e {
		return data, false
	}
	pat := []byte{0xa6, 0x03, 0x02, 0x01, 0x07}
	i := bytes.Index(data, pat)
	if i < 0 {
		return data, false
	}
	out := append([]byte(nil), data...)
	out[i+4] = code
	return out, true
}

type r2KDCErrorRelay struct {
	target    string
	code      byte
	tcp       net.Listener
	udp       net.PacketConn
	port      int
	mu        sync.Mutex
	rewrites  int
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func startR2KDCErrorRelay(k *env.KDC, code byte) (*r2KDCErrorRelay, error) {
	target, err := r2ReadKDCAddress(k)
	if err != nil {
		return nil, err
	}
	var tcp net.Listener
	var udp net.PacketConn
	var port int
	for attempt := 0; attempt < 30; attempt++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		p := ln.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			_ = ln.Close()
			continue
		}
		tcp, udp, port = ln, pc, p
		break
	}
	if tcp == nil || udp == nil {
		return nil, errors.New("could not bind TCP and UDP relay on one port")
	}
	r := &r2KDCErrorRelay{target: target, code: code, tcp: tcp, udp: udp, port: port}
	r.wg.Go(func() {
		for {
			c, err := r.tcp.Accept()
			if err != nil {
				return
			}
			r.wg.Go(func() { r.handleTCP(c) })
		}
	})
	r.wg.Go(func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := r.udp.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			r.wg.Go(func() { r.handleUDP(pkt, addr) })
		}
	})
	return r, nil
}

func (r *r2KDCErrorRelay) Port() int { return r.port }

func (r *r2KDCErrorRelay) Rewrites() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rewrites
}

func (r *r2KDCErrorRelay) noteRewrite() {
	r.mu.Lock()
	r.rewrites++
	r.mu.Unlock()
}

func (r *r2KDCErrorRelay) handleTCP(c net.Conn) {
	defer c.Close()
	t, err := net.DialTimeout("tcp", r.target, 2*time.Second)
	if err != nil {
		return
	}
	defer t.Close()
	go func() {
		_, _ = io.Copy(t, c)
		if tc, ok := t.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	br := bufio.NewReader(t)
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > 1<<20 {
			return
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(br, body); err != nil {
			return
		}
		if out, ok := r2RewriteKRBError(body, r.code); ok {
			body = out
			r.noteRewrite()
		}
		var oh [4]byte
		binary.BigEndian.PutUint32(oh[:], uint32(len(body)))
		if _, err := c.Write(oh[:]); err != nil {
			return
		}
		if _, err := c.Write(body); err != nil {
			return
		}
	}
}

func (r *r2KDCErrorRelay) handleUDP(pkt []byte, addr net.Addr) {
	c, err := net.DialTimeout("udp", r.target, 2*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(pkt); err != nil {
		return
	}
	body := make([]byte, 65536)
	n, err := c.Read(body)
	if err != nil {
		return
	}
	out := body[:n]
	if rewritten, ok := r2RewriteKRBError(out, r.code); ok {
		out = rewritten
		r.noteRewrite()
	}
	_, _ = r.udp.WriteTo(out, addr)
}

func (r *r2KDCErrorRelay) Close() {
	r.closeOnce.Do(func() {
		_ = r.tcp.Close()
		_ = r.udp.Close()
	})
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

// BREAKER-7:
//
//	"when the KDC answers 20 or 32, then this TGT is retired: it is no longer
//	 usable and is never sent again." "If none [service ticket] has, the
//	 attempt ends as a failure, whatever else it could do. The login is left
//	 to the next one."
func runRuleBreaker17RetiredTGT(ctx context.Context, cc *CaseContext) error {
	var failures []error
	for _, v := range []struct {
		name string
		code byte
	}{
		{"tgs-error-20", 20},
		{"tgs-error-32", 32},
	} {
		if err := r2RetiredTGTVariant(ctx, cc, v.name, v.code); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", v.name, err))
		}
	}
	return errors.Join(failures...)
}

func r2RetiredTGTVariant(ctx context.Context, cc *CaseContext, label string, code byte) error {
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
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	relay, err := startR2KDCErrorRelay(k, code)
	if err != nil {
		return err
	}
	defer relay.Close()
	if err := r2SetKDCAddress(k, relay.Port()); err != nil {
		return err
	}
	// Make the real KDC answer the first TGS request with error 7; the relay
	// rewrites that KRB-ERROR to the tested final error code 20 or 32.
	if err := breakerKadmin(ctx, k, "modprinc -allow_tix "+k.SPN); err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil,
		"-password-file", pw, "-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	baseAS, err := k.ASReqs()
	if err != nil {
		return err
	}
	baseTGS, err := k.TGSReqs()
	if err != nil {
		return err
	}
	m, err := breakerRequest(ctx, p, label+" first request")
	if err != nil {
		return err
	}
	if err := breakerRefusal(m, up, 0, label+" first request"); err != nil {
		return err
	}
	if err := sleepCtx(ctx, 150*time.Millisecond); err != nil {
		return err
	}
	if relay.Rewrites() == 0 {
		return fmt.Errorf("relay did not see a TGS KRB-ERROR 7 to rewrite; KDC tail: %s", k.LogTail(8))
	}
	as1, err := k.ASReqs()
	if err != nil {
		return err
	}
	tgs1, err := k.TGSReqs()
	if err != nil {
		return err
	}
	if d := tgs1 - baseTGS; d != 1 {
		return fmt.Errorf("first request sent %d TGS requests, want exactly 1: the TGT was presented again in the same attempt after error %d; KDC tail: %s",
			d, code, k.LogTail(8))
	}
	if d := as1 - baseAS; d < 1 || d > 2 {
		return fmt.Errorf("first request sent %d AS requests, want one login attempt (1 or 2 AS lines); KDC tail: %s", d, k.LogTail(8))
	}
	// Restore the service principal to healthy and ask again.
	if err := breakerKadmin(ctx, k, "modprinc +allow_tix "+k.SPN); err != nil {
		return err
	}
	asBefore2, err := k.ASReqs()
	if err != nil {
		return err
	}
	tgsBefore2, err := k.TGSReqs()
	if err != nil {
		return err
	}
	m, err = breakerRequest(ctx, p, label+" second request")
	if err != nil {
		return err
	}
	if err := breakerSuccess(m, up, 1, label+" second request"); err != nil {
		return err
	}
	if err := sleepCtx(ctx, 150*time.Millisecond); err != nil {
		return err
	}
	as2, err := k.ASReqs()
	if err != nil {
		return err
	}
	tgs2, err := k.TGSReqs()
	if err != nil {
		return err
	}
	if as2 <= asBefore2 {
		return fmt.Errorf("next attempt did not log in again (AS_REQ stayed %d): it reused the TGT retired by error %d; KDC tail: %s",
			asBefore2, code, k.LogTail(8))
	}
	if d := tgs2 - tgsBefore2; d != 1 {
		return fmt.Errorf("second request sent %d TGS requests, want exactly 1 with the new TGT; KDC tail: %s", d, k.LogTail(8))
	}
	return nil
}

// ---------------------------------------------------------------------------
// TUNNEL-15 before commit with non-zero response timeout.

// TUNNEL-15:
//
//	"When the client aborts before the commit or during a refusal, the proxy
//	 stops the work for this exchange at once. It sends no further CONNECT.
//	 It closes a connection attempt, or closes the connection as soon as the
//	 attempt succeeds. It closes an upstream connection that awaits an answer.
//	 It does not wait for R, for C or for a word from the far side."
func runRuleTunnel18ResetBeforeAnswer(ctx context.Context, cc *CaseContext) error {
	var failures []error
	for _, v := range []struct {
		name  string
		flags []string
	}{
		{"default-response-timeout", nil},
		{"response-timeout-60s", []string{"-response-timeout", "60s"}},
	} {
		if err := r2SilentAbort(ctx, cc, v.name, v.flags); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", v.name, err))
		}
	}
	return errors.Join(failures...)
}

func r2SilentAbort(ctx context.Context, cc *CaseContext, label string, flags []string) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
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
		rawHead := string(req.RawHead)
		reqSeen <- struct{}{}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 256)
		n, rerr := br.Read(buf)
		if n > 0 {
			closedCh <- fmt.Errorf("proxy sent further bytes %q after CONNECT while awaiting an answer (raw CONNECT head %q)",
				rawSnippet(buf[:n], 256), rawHead)
			return
		}
		if rerr != nil && isRuleTimeout(rerr) {
			closedCh <- fmt.Errorf("upstream connection stayed open 3s after the client reset (raw CONNECT head %q)", rawHead)
			return
		}
		closedCh <- nil
	})
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr(), nil, flags...)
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
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	select {
	case <-reqSeen:
	case <-time.After(3 * time.Second):
		return errors.New("upstream did not receive the CONNECT")
	}
	tReset := time.Now()
	closeRuleReset(conn)
	select {
	case err := <-closedCh:
		if err != nil {
			return err
		}
		if elapsed := time.Since(tReset); elapsed > 3*time.Second {
			return fmt.Errorf("upstream closed after %s following the client reset, want within 3s", elapsed.Round(time.Millisecond))
		}
	case <-time.After(3500 * time.Millisecond):
		return errors.New("upstream connection did not close within 3s after the client reset")
	}
	return nil
}

// ---------------------------------------------------------------------------
// TUNNEL-5: 2xx with conflicting/invalid Content-Length is an agreement.

// TUNNEL-5 row:
//
//	"2xx, whatever Content-Length and Transfer-Encoding say | an agreement,
//	 and the next byte is tunnel data"
//
// and TUNNEL-4: "A 2xx has no Transfer-Encoding and no Content-Length."
func runRuleTunnel19AgreementBadCL(ctx context.Context, cc *CaseContext) error {
	var failures []error
	for _, v := range []struct {
		name string
		head string
	}{
		{"conflicting-content-length", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 7\r\n\r\n"},
		{"invalid-content-length", "HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n"},
	} {
		if err := r2AgreementBadCLVariant(ctx, cc, v.name, v.head); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", v.name, err))
		}
	}
	return errors.Join(failures...)
}

func r2AgreementBadCLVariant(ctx context.Context, cc *CaseContext, label, replyHead string) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	upstreamData := "UPSTREAM-TUNNEL-AFTER-BAD-CL-" + label
	clientData := "CLIENT-TUNNEL-" + label
	scriptErr := make(chan error, 1)
	srv, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx != 0 {
			scriptErr <- fmt.Errorf("unexpected upstream connection #%d", idx+1)
			return
		}
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		br := bufio.NewReader(c)
		req, err := ReadRequest(br, true)
		if err != nil {
			scriptErr <- fmt.Errorf("read CONNECT: %w", err)
			return
		}
		if req.Method != "CONNECT" {
			scriptErr <- fmt.Errorf("upstream method %q, want CONNECT", req.Method)
			return
		}
		if _, err := io.WriteString(c, replyHead+upstreamData); err != nil {
			scriptErr <- fmt.Errorf("write 200 and tunnel data: %w", err)
			return
		}
		buf := make([]byte, len(clientData))
		if _, err := io.ReadFull(br, buf); err != nil {
			scriptErr <- fmt.Errorf("read client tunnel data: %w", err)
			return
		}
		if string(buf) != clientData {
			scriptErr <- fmt.Errorf("client tunnel data %q, want %q", string(buf), clientData)
			return
		}
		scriptErr <- nil
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil)
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponseFor(br, true, "CONNECT")
	if err != nil {
		return fmt.Errorf("read 200 response: %w", err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200 agreement, got %d", resp.StatusCode)
	}
	if resp.Joined("Content-Length") != "" || resp.Joined("Transfer-Encoding") != "" {
		return fmt.Errorf("2xx to CONNECT carries framing headers CL=%q TE=%q", resp.Joined("Content-Length"), resp.Joined("Transfer-Encoding"))
	}
	got := make([]byte, len(upstreamData))
	if _, err := io.ReadFull(br, got); err != nil {
		return fmt.Errorf("next bytes after 200 were not tunnel data: %w (got %q)", err, string(got))
	}
	if string(got) != upstreamData {
		return fmt.Errorf("tunnel data from upstream %q, want %q", string(got), upstreamData)
	}
	if _, err := io.WriteString(conn, clientData); err != nil {
		return fmt.Errorf("write client tunnel data: %w", err)
	}
	select {
	case err := <-scriptErr:
		if err != nil {
			return err
		}
	case <-time.After(2 * time.Second):
		return errors.New("upstream script did not finish")
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// r2WatchSecondUpstream keeps the first upstream connection open (a FIN would
// turn an unusable header into connection_terminated) while watching for a
// second CONNECT on it, until the test closes the server.
func r2WatchSecondUpstream(s *ruleServer, c net.Conn, br *bufio.Reader, label string) {
	go func() {
		_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		buf := make([]byte, 512)
		for {
			n, rerr := br.Read(buf)
			if n > 0 {
				s.AddErr("%s: second CONNECT or further bytes on the first upstream connection: %s", label, rawSnippet(buf[:n], 512))
				return
			}
			if rerr != nil {
				return
			}
		}
	}()
	<-s.Done()
}

// ---------------------------------------------------------------------------
// TUNNEL-5: unusable 407 framing.

// TUNNEL-5 rows: "Not valid HTTP/1.x ... | unusable",
// "HTTP/1.0 with Transfer-Encoding ... | unusable",
// "Any status but 2xx, with an invalid or conflicting Content-Length | unusable".
// TUNNEL-6: "The upstream proxy sends an unusable answer | 502 |
// error=http_protocol_error". TUNNEL-7: no second CONNECT without a challenge.
func runRuleTunnel20Unusable407(ctx context.Context, cc *CaseContext) error {
	subs := []struct {
		name  string
		reply string
	}{
		{"407-invalid-content-length", "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: nope\r\n\r\n"},
		{"407-conflicting-content-length", "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"},
		{"407-http10-transfer-encoding", "HTTP/1.0 407 Proxy Authentication Required\r\nTransfer-Encoding: chunked\r\n\r\n"},
		{"407-invalid-header-section", "HTTP/1.1 407 Proxy Authentication Required\r\nNot-A-Header\r\n\r\n"},
	}
	var failures []error
	for _, sc := range subs {
		if err := r2Unusable407Variant(ctx, cc, sc.name, sc.reply); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", sc.name, err))
		}
	}
	return errors.Join(failures...)
}

func r2Unusable407Variant(ctx context.Context, cc *CaseContext, label, reply string) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	srv, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx != 0 {
			s.AddErr("second upstream connection after unusable 407")
			return
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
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
		if _, err := io.WriteString(c, reply); err != nil {
			s.AddErr("write unusable 407: %v", err)
			return
		}
		r2WatchSecondUpstream(s, c, br, "unusable 407")
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil)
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
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	if err := checkOneFinalErrorAnswer(conn, 502, "http_protocol_error", 2500*time.Millisecond); err != nil {
		return err
	}
	if err := sleepCtx(ctx, 600*time.Millisecond); err != nil {
		return err
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return fmt.Errorf("%s; KDC tail: %s", strings.Join(errs, "; "), k.LogTail(5))
	}
	return nil
}

// ---------------------------------------------------------------------------
// TUNNEL-6: reset after set-up or after CONNECT is connection_terminated.

// TUNNEL-6 rows:
//
//	"The far side refuses the TCP connection | 502 | error=connection_refused"
//	"The connection is lost after its set-up, a borrowed idle one included:
//	 the upstream proxy ends its sending before a whole final header section,
//	 or the far side aborts before the commit ... | 502 |
//	 error=connection_terminated"
func runRuleTunnel21ResetClassification(ctx context.Context, cc *CaseContext) error {
	var failures []error
	for _, resetAfterRead := range []bool{false, true} {
		name := "reset-right-after-handshake"
		if resetAfterRead {
			name = "reset-after-CONNECT"
		}
		if err := r2ResetClassificationVariant(ctx, cc, name, resetAfterRead); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
		}
	}
	if err := r2ClosedPortConnRefused(ctx, cc); err != nil {
		failures = append(failures, fmt.Errorf("closed-port: %w", err))
	}
	return errors.Join(failures...)
}

func r2ImmediateResetListener() (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var sockErr error
		if err := rc.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptLinger(int(fd), syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1, Linger: 0})
		}); err != nil {
			return err
		}
		return sockErr
	}}
	return lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
}

func r2WaitForUpstreamRequest(conn net.Conn, timeout time.Duration) error {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return fmt.Errorf("accepted connection %T does not expose syscall.Conn", conn)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for {
		var n int
		var recvErr error
		if err := raw.Control(func(fd uintptr) {
			var b [1]byte
			n, _, recvErr = syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		}); err != nil {
			return err
		}
		if recvErr == nil && n > 0 {
			return nil
		}
		if recvErr != nil && recvErr != syscall.EAGAIN && recvErr != syscall.EWOULDBLOCK {
			return recvErr
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no request bytes arrived within %s", timeout)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func r2ResetClassificationVariant(ctx context.Context, cc *CaseContext, label string, afterRead bool) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	if !afterRead {
		ln, err := r2ImmediateResetListener()
		if err != nil {
			return err
		}
		defer ln.Close()
		p, err := cc.startProxy(ctx, k, ln.Addr().String(), nil)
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
		if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
			return fmt.Errorf("write CONNECT: %w", err)
		}
		accepted, err := ln.Accept()
		if err != nil {
			return err
		}
		if tc, ok := accepted.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		// Wait until the proxy has completed its dial and written its
		// CONNECT request, without reading the request. The reset is then
		// sent right after handshake set-up, never racing the dial.
		if err := r2WaitForUpstreamRequest(accepted, 2*time.Second); err != nil {
			_ = accepted.Close()
			return err
		}
		if err := accepted.Close(); err != nil {
			return err
		}
		if err := checkOneFinalErrorAnswer(conn, 502, "connection_terminated", 2500*time.Millisecond); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		return nil
	}
	upstreamAddr := ""
	var cleanup func()
	{
		srv, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
			if idx != 0 {
				closeRuleReset(c)
				return
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(c)
			req, err := ReadRequest(br, true)
			if err == nil && req.Method != "CONNECT" {
				s.AddErr("upstream method %q, want CONNECT", req.Method)
			}
			closeRuleReset(c)
		})
		if err != nil {
			return err
		}
		upstreamAddr, cleanup = srv.Addr(), srv.Close
		defer cleanup()
	}
	p, err := cc.startProxy(ctx, k, upstreamAddr, nil)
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
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	if err := checkOneFinalErrorAnswer(conn, 502, "connection_terminated", 2500*time.Millisecond); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	return nil
}

func r2ClosedPortConnRefused(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	dead, err := freeClosedAddr()
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, dead, nil)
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
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	return checkOneFinalErrorAnswer(conn, 502, "connection_refused", 2500*time.Millisecond)
}

// ---------------------------------------------------------------------------
// TUNNEL-5: valid HTTP/1.1 103 with Transfer-Encoding vs invalid 1xx.

// TUNNEL-5 rows:
//
//	"Any status but 2xx, with an invalid or conflicting Content-Length |
//	 an unusable answer"; "Another 1xx | nothing: the proxy goes on reading";
//	"2xx ... | an agreement, and the next byte is tunnel data".
func runRuleTunnel22Interim103(ctx context.Context, cc *CaseContext) error {
	var failures []error
	if err := r2Valid103TE(ctx, cc); err != nil {
		failures = append(failures, fmt.Errorf("valid-103-with-TE: %w", err))
	}
	if err := r2Invalid103Variant(ctx, cc); err != nil {
		failures = append(failures, fmt.Errorf("invalid-103-conflicting-CL: %w", err))
	}
	return errors.Join(failures...)
}

func r2Valid103TE(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	const upstreamData = "UPSTREAM-AFTER-103-WITH-TE"
	const clientData = "CLIENT-AFTER-103-WITH-TE"
	scriptErr := make(chan error, 1)
	srv, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx != 0 {
			scriptErr <- fmt.Errorf("unexpected upstream connection #%d", idx+1)
			return
		}
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		br := bufio.NewReader(c)
		req, err := ReadRequest(br, true)
		if err != nil {
			scriptErr <- fmt.Errorf("read CONNECT: %w", err)
			return
		}
		if req.Method != "CONNECT" {
			scriptErr <- fmt.Errorf("upstream method %q, want CONNECT", req.Method)
			return
		}
		if _, err := io.WriteString(c, "HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\n"); err != nil {
			scriptErr <- fmt.Errorf("write 103: %w", err)
			return
		}
		time.Sleep(50 * time.Millisecond)
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"+upstreamData); err != nil {
			scriptErr <- fmt.Errorf("write 200 and tunnel data: %w", err)
			return
		}
		buf := make([]byte, len(clientData))
		if _, err := io.ReadFull(br, buf); err != nil {
			scriptErr <- fmt.Errorf("read client tunnel data: %w", err)
			return
		}
		if string(buf) != clientData {
			scriptErr <- fmt.Errorf("client tunnel data %q, want %q", string(buf), clientData)
			return
		}
		scriptErr <- nil
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil)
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
	var final *Message
	for i := 0; i < 5; i++ {
		m, err := ReadResponseFor(br, true, "CONNECT")
		if err != nil {
			return fmt.Errorf("read response: %w", err)
		}
		if m.StatusCode == 101 {
			return fmt.Errorf("proxy relayed a 101 before final answer: %s", m.StatusLine)
		}
		if m.StatusCode >= 100 && m.StatusCode < 200 {
			continue
		}
		final = m
		break
	}
	if final == nil {
		return errors.New("no final response after 103 with Transfer-Encoding")
	}
	if final.StatusCode != 200 {
		return fmt.Errorf("final status: want 200 tunnel, got %d (%s)", final.StatusCode, final.StatusLine)
	}
	if final.Joined("Content-Length") != "" || final.Joined("Transfer-Encoding") != "" {
		return fmt.Errorf("tunnel 2xx has framing headers CL=%q TE=%q", final.Joined("Content-Length"), final.Joined("Transfer-Encoding"))
	}
	got := make([]byte, len(upstreamData))
	if _, err := io.ReadFull(br, got); err != nil {
		return fmt.Errorf("read tunnel data after 200: %w (got %q)", err, string(got))
	}
	if string(got) != upstreamData {
		return fmt.Errorf("tunnel data %q, want %q", string(got), upstreamData)
	}
	if _, err := io.WriteString(conn, clientData); err != nil {
		return err
	}
	select {
	case err := <-scriptErr:
		if err != nil {
			return err
		}
	case <-time.After(2 * time.Second):
		return errors.New("upstream script did not finish")
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func r2Invalid103Variant(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	const bad103 = "HTTP/1.1 103 Early Hints\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"
	srv, err := startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx != 0 {
			s.AddErr("second upstream connection after unusable 103")
			return
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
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
		if _, err := io.WriteString(c, bad103); err != nil {
			s.AddErr("write invalid 103: %v", err)
			return
		}
		r2WatchSecondUpstream(s, c, br, "unusable 103")
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil)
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
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	if err := checkOneFinalErrorAnswer(conn, 502, "http_protocol_error", 2500*time.Millisecond); err != nil {
		return err
	}
	if err := sleepCtx(ctx, 600*time.Millisecond); err != nil {
		return err
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ---------------------------------------------------------------------------
// TUNNEL-14 TLS 1.2: no client byte after the upstream ended its sending.

// TUNNEL-14 TLS 1.2:
//
//	"When the proxy reads the upstream's end, in the same step it replies,
//	 unless it has already ended its sending there, closes the upstream
//	 connection, and discards what it holds for it, in a final drain of that
//	 connection too. What it still receives for it is discarded as well."
//
// Final drain: "The proxy passes on what it holds for that side, and then
// makes its own end... It reads and discards what the side sends."
func runRuleTunnel23NoLateClientData(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newTLSFixtures(k)
	if err != nil {
		return err
	}
	const banner = "UPSTREAM-BANNER-BEFORE-END"
	const lateClient = "LATE-CLIENT-DATA-AFTER-UPSTREAM-END"
	lateSent := make(chan struct{})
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
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(c)
		req, err := ReadRequest(br, true)
		if err != nil {
			resultCh <- fmt.Errorf("read CONNECT: %w", err)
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
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"+banner); err != nil {
			resultCh <- fmt.Errorf("write 200 and banner: %w", err)
			return
		}
		if err := c.CloseWrite(); err != nil {
			resultCh <- fmt.Errorf("send upstream close_notify: %w", err)
			return
		}
		// Read the proxy's reply. Application data received here after our
		// close_notify is already a violation.
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		var gotAfter []byte
		buf := make([]byte, 4096)
		for {
			n, rerr := c.Read(buf)
			if n > 0 {
				gotAfter = append(gotAfter, buf[:n]...)
			}
			if rerr != nil {
				break
			}
		}
		if len(gotAfter) > 0 {
			resultCh <- fmt.Errorf("proxy passed client bytes to the TLS 1.2 upstream after the upstream ended its sending: %s (record types %v)",
				rawSnippet(gotAfter, 256), r2TLSRecordTypes(rc.Bytes()))
			return
		}
		select {
		case <-lateSent:
		case <-time.After(2500 * time.Millisecond):
			resultCh <- errors.New("client did not send its late bytes")
			return
		}
		time.Sleep(250 * time.Millisecond)
		_ = rawConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var tail []byte
		for {
			n, rerr := rawConn.Read(buf)
			if n > 0 {
				tail = append(tail, buf[:n]...)
			}
			if rerr != nil {
				break
			}
		}
		if len(tail) > 0 {
			resultCh <- fmt.Errorf("proxy sent raw bytes to the TLS 1.2 upstream after the upstream ended its sending: %s (record types %v)",
				rawSnippet(tail, 256), r2TLSRecordTypes(rc.Bytes()))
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
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponseFor(br, true, "CONNECT")
	if err != nil || resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT response: resp=%v err=%w", resp, err)
	}
	gotBanner := make([]byte, len(banner))
	if _, err := io.ReadFull(br, gotBanner); err != nil {
		return fmt.Errorf("read upstream banner: %w", err)
	}
	if string(gotBanner) != banner {
		return fmt.Errorf("upstream banner %q, want %q", string(gotBanner), banner)
	}
	// The upstream's end of sending must reach the client while its write
	// side stays open.
	one := make([]byte, 1)
	n, rerr := br.Read(one)
	if n > 0 {
		return fmt.Errorf("unexpected client byte %q after upstream banner", string(one[:n]))
	}
	if rerr == nil || isRuleTimeout(rerr) {
		return fmt.Errorf("client did not observe the upstream end of sending: %v", rerr)
	}
	if !errors.Is(rerr, io.EOF) {
		return fmt.Errorf("client observed %v, want FIN after upstream end", rerr)
	}
	if _, err := io.WriteString(conn, lateClient); err != nil {
		close(lateSent)
		return fmt.Errorf("client could not send late bytes after upstream end: %w", err)
	}
	close(lateSent)
	select {
	case err := <-resultCh:
		if err != nil {
			return fmt.Errorf("TUNNEL-14 TLS 1.2 late client bytes: %w", err)
		}
	case <-time.After(4 * time.Second):
		return errors.New("TUNNEL-14 TLS 1.2: upstream script did not finish")
	}
	return nil
}

func r2TLSRecordTypes(raw []byte) []byte {
	types, err := parseTLSRecordTypes(raw)
	if err != nil {
		return nil
	}
	return types
}

func init() {
	registerCoded(CodedCase{
		ID: "rule-breaker-16-empty-password", Catalogue: "FEAT-RULE-16", Parallel: true,
		Catches: "sends an AS request with a proof for an empty, CRLF-only or missing password file, or counts those missing-value requests toward the breaker",
		Run:     runRuleBreaker16EmptyPassword,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-17-retired-tgt", Catalogue: "FEAT-RULE-17", Parallel: true,
		Catches: "re-presents a TGT in the same attempt or a later one after TGS KDC error 20 or 32, instead of retiring it and logging in again next attempt",
		Run:     runRuleBreaker17RetiredTGT,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-18-reset-before-answer", Catalogue: "FEAT-RULE-18", Parallel: true,
		Catches: "leaves the upstream connection open after a client reset before the upstream answer with default or 60s -response-timeout",
		Run:     runRuleTunnel18ResetBeforeAnswer,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-19-agreement-bad-cl", Catalogue: "FEAT-RULE-19", Parallel: true,
		Catches: "rejects or mis-frames a 200 CONNECT response with conflicting or invalid Content-Length instead of treating it as an agreement and next bytes as tunnel data",
		Run:     runRuleTunnel19AgreementBadCL,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-20-unusable-407", Catalogue: "FEAT-RULE-20", Parallel: true,
		Catches: "treats a 407 with invalid/conflicting Content-Length, HTTP/1.0 with TE or invalid header section as a challenge; answers other than 502 http_protocol_error or sends a second CONNECT",
		Run:     runRuleTunnel20Unusable407,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-21-reset-classification", Catalogue: "FEAT-RULE-21", Parallel: true,
		Catches: "classifies a reset right after the TCP handshake or after CONNECT as connection_refused, or a closed port as connection_terminated",
		Run:     runRuleTunnel21ResetClassification,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-22-interim-103", Catalogue: "FEAT-RULE-22", Parallel: true,
		Catches: "rejects a valid HTTP/1.1 103 with Transfer-Encoding before a 200, or treats a 103 with conflicting Content-Length as a valid/ignorable 1xx instead of 502 http_protocol_error",
		Run:     runRuleTunnel22Interim103,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-23-late-client-data-tls12", Catalogue: "FEAT-RULE-23", Parallel: true,
		Catches: "passes a client byte to a TLS 1.2 upstream after the upstream ended its sending",
		Run:     runRuleTunnel23NoLateClientData,
	})
}
