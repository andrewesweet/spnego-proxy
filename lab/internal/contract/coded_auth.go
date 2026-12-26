package contract

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

const (
	credentialErrBody  = "spnego-proxy error: proxy_internal_error\n\nKerberos credentials are expired or unavailable.\n\nSuggested action: Run 'kinit' to obtain or refresh Kerberos credentials, then retry. Run 'klist' to check current ticket status.\n"
	negotiationErrBody = "spnego-proxy error: proxy_internal_error\n\nSPNEGO negotiation with the KDC failed.\n\nSuggested action: Check the service principal name (-spn flag) and Kerberos realm configuration. Verify the KDC is reachable.\n"
	breakerErrBody     = "spnego-proxy error: proxy_internal_error\n\nToken acquisition is temporarily disabled after repeated failures (circuit breaker open).\n\nSuggested action: The proxy will automatically retry after a cooldown period. Check Kerberos credentials and the KDC. Run 'klist' to verify ticket status.\n"
	unparseableErrBody = "spnego-proxy error: http_protocol_error\n\nThe upstream proxy sent a response that could not be parsed as valid HTTP.\n\nSuggested action: This may indicate a misconfigured upstream proxy. Contact the upstream proxy administrator.\n"
	refusedErrBody     = "spnego-proxy error: connection_refused\n\nThe upstream proxy refused the connection.\n\nSuggested action: Verify the upstream proxy is running and listening on the configured address. Check firewall rules and network connectivity.\n"
	timeoutErrBody     = "spnego-proxy error: connection_timeout\n\nThe proxy timed out connecting to the upstream proxy.\n\nSuggested action: Verify the upstream proxy address and that it is reachable from this host. Check for network connectivity issues or firewall rules.\n"
	terminatedErrBody  = "spnego-proxy error: connection_terminated\n\nThe connection to the upstream proxy was lost while relaying the request.\n\nSuggested action: The upstream proxy may have closed the connection unexpectedly. Retry the request.\n"
	httpRequestErrBody = "spnego-proxy error: http_request_error\n\nThe proxy could not read or parse the HTTP request.\n\nSuggested action: Verify the client is sending a well-formed HTTP request to the proxy.\n"
	loopErrBody        = "spnego-proxy error: proxy_loop_detected\n\nA routing loop was detected: the request has already passed through this proxy instance.\n\nSuggested action: Check the proxy chain configuration for circular routing. The Via header in the request contains this proxy's identity.\n"
	clientDeniedBody   = "spnego-proxy error: http_request_denied\n\nClient IP is not in the allowlist.\n\nSuggested action: Contact the proxy administrator to add your IP to the -allowed-ips list.\n"
	forbiddenPortBody  = "spnego-proxy error: http_request_denied\n\nCONNECT to the requested port is not allowed.\n\nSuggested action: The proxy restricts CONNECT tunneling to specific ports. Contact the proxy administrator.\n"
)

const testGET = "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"

func expectProxyError(m *Message, status int, token, body string) error {
	if m.StatusCode != status {
		return fmt.Errorf("status: want %d, got %d", status, m.StatusCode)
	}
	if got := m.Joined("Proxy-Status"); got != "spnego-proxy; error="+token {
		return fmt.Errorf("Proxy-Status: want %q, got %q", "spnego-proxy; error="+token, got)
	}
	if got := m.Joined("Content-Type"); got != "text/plain; charset=utf-8" {
		return fmt.Errorf("Content-Type: want text/plain; charset=utf-8, got %q", got)
	}
	if got := m.Joined("Connection"); got != "close" {
		return fmt.Errorf("Connection: want close, got %q", got)
	}
	if len(m.Body) != len(body) {
		return fmt.Errorf("body length: want %d, got %d (body %q)", len(body), len(m.Body), string(m.Body))
	}
	if string(m.Body) != body {
		return fmt.Errorf("body:\nwant %q\ngot  %q", body, string(m.Body))
	}
	return nil
}

func startFreshKDC(ctx context.Context) (*env.KDC, error) {
	return env.StartKDC(ctx)
}

func runAuthTokenValid(ctx context.Context, cc *CaseContext) error {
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
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("status: want 200, got %d body=%q", m.StatusCode, string(m.Body))
	}
	reqs := up.Requests()
	if len(reqs) < 1 {
		return errors.New("upstream received no request")
	}
	auth := reqs[0].Joined("Proxy-Authorization")
	if !strings.HasPrefix(auth, "Negotiate ") {
		return fmt.Errorf("Proxy-Authorization prefix: want `Negotiate `, got %q", auth)
	}
	tok := strings.TrimPrefix(auth, "Negotiate ")
	raw, err := base64.StdEncoding.DecodeString(tok)
	if err != nil {
		return fmt.Errorf("token base64: %w", err)
	}
	if len(raw) == 0 || raw[0] != 0x60 {
		return fmt.Errorf("token DER: want leading 0x60, got %x", raw[:min(len(raw), 4)])
	}
	if !bytes.Contains(raw, []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}) {
		return errors.New("token does not contain SPNEGO OID 1.3.6.1.5.5.2")
	}
	principal, err := env.VerifyToken(k, tok)
	if err != nil {
		return fmt.Errorf("token rejected by MIT GSSAPI: %w", err)
	}
	if principal != "alice@TEST.LOCAL" {
		return fmt.Errorf("principal: want alice@TEST.LOCAL, got %q", principal)
	}
	return nil
}

func runCredentialFailure(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-file", pw)
	if err != nil {
		return err
	}
	defer p.Stop()
	before, _ := k.ASReqs()
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if err := expectProxyError(m, 502, "proxy_internal_error", credentialErrBody); err != nil {
		return err
	}
	if len(up.Requests()) != 0 {
		return fmt.Errorf("upstream received %d request(s), want 0", len(up.Requests()))
	}
	after, _ := k.ASReqs()
	if after-before != 2 {
		return fmt.Errorf("KDC AS_REQ lines: want +2 for one login attempt, got +%d", after-before)
	}
	return nil
}

func runNegotiationFailure(ctx context.Context, cc *CaseContext) error {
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
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-spn", "HTTP/nonexistent")
	if err != nil {
		return err
	}
	defer p.Stop()
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if err := expectProxyError(m, 502, "proxy_internal_error", negotiationErrBody); err != nil {
		return err
	}
	if len(up.Requests()) != 0 {
		return fmt.Errorf("upstream received %d request(s), want 0", len(up.Requests()))
	}
	return nil
}

func runPasswordFileHandling(ctx context.Context, cc *CaseContext) error {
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
	// Trailing CRLF accepted and stripped.
	pw, err := copyPasswordFile(k, k.Password+"\r\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-file", pw)
	if err != nil {
		return err
	}
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		_ = p.Stop()
		return err
	}
	if m.StatusCode != 200 {
		_ = p.Stop()
		return fmt.Errorf("with trailing CRLF password: status %d body %q", m.StatusCode, string(m.Body))
	}
	_ = p.Stop()
	// Owner-read-only 0400 accepted.
	pw400, err := copyPasswordFile(k, k.Password, 0o400)
	if err != nil {
		return err
	}
	p2, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-file", pw400)
	if err != nil {
		return err
	}
	_ = p2.Stop()
	// Insecure permission rejected at startup with exit 1.
	dir, err := os.MkdirTemp("", "lab-pw-")
	if err != nil {
		return err
	}
	pwBad, err := writePasswordTemp(dir, k.Password, 0o644)
	if err != nil {
		return err
	}
	code, _, errText, err := runBinary(ctx, cc.Bin, nil,
		"-addr", "127.0.0.1:0", "-proxy", "127.0.0.1:1",
		"-config", k.Krb5Conf, "-user", k.User, "-realm", k.Realm, "-password-file", pwBad)
	if err != nil {
		return err
	}
	if code != 1 || !strings.Contains(errText, "insecure permissions") {
		return fmt.Errorf("insecure permissions: want exit 1 with insecure permissions, got exit %d stderr %q", code, errText)
	}
	// Missing file rejected.
	code, _, errText, err = runBinary(ctx, cc.Bin, nil,
		"-addr", "127.0.0.1:0", "-proxy", "127.0.0.1:1",
		"-config", k.Krb5Conf, "-user", k.User, "-realm", k.Realm, "-password-file", "/nonexistent/pw")
	if err != nil {
		return err
	}
	if code != 1 || !strings.Contains(errText, "failed to open password file") {
		return fmt.Errorf("missing file: want exit 1 with failed to open password file, got exit %d stderr %q", code, errText)
	}
	// Non-terminal stdin with no password-file rejected.
	code, _, errText, err = runBinary(ctx, cc.Bin, nil,
		"-addr", "127.0.0.1:0", "-proxy", "127.0.0.1:1",
		"-config", k.Krb5Conf, "-user", k.User, "-realm", k.Realm)
	if err != nil {
		return err
	}
	if code != 1 || !strings.Contains(errText, "stdin is not a terminal") {
		return fmt.Errorf("non-terminal stdin: want exit 1 with stdin is not a terminal, got exit %d stderr %q", code, errText)
	}
	return nil
}

func runLockoutAndCorrectedFile(ctx context.Context, cc *CaseContext) error {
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
	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-file", pw, "-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	baseAS, _ := k.ASReqs()
	// First attempt reaches KDC and is rejected.
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if err := expectProxyError(m, 502, "proxy_internal_error", credentialErrBody); err != nil {
		return fmt.Errorf("first wrong-password attempt: %w", err)
	}
	as1, _ := k.ASReqs()
	if as1-baseAS != 2 {
		return fmt.Errorf("after first wrong password: AS_REQ delta want 2, got %d", as1-baseAS)
	}
	// Three further attempts must be refused locally without AS traffic.
	for i := 0; i < 3; i++ {
		m, err := sendRequestAndRead(p.Addr, testGET)
		if err != nil {
			return err
		}
		if m.StatusCode != 502 || string(m.Body) != credentialErrBody {
			return fmt.Errorf("refused attempt %d: want 502 credential body, got %d %q", i+1, m.StatusCode, string(m.Body))
		}
	}
	as2, _ := k.ASReqs()
	if as2 != as1 {
		return fmt.Errorf("while password latched: AS_REQ delta want 0, got %d", as2-as1)
	}
	// Same effective password with trailing CRLF must not unlock.
	if err := os.WriteFile(pw, []byte("wrong-password\r\n"), 0o600); err != nil {
		return err
	}
	m, err = sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 502 || string(m.Body) != credentialErrBody {
		return fmt.Errorf("same password with CRLF: want credential refusal, got %d %q", m.StatusCode, string(m.Body))
	}
	as3, _ := k.ASReqs()
	if as3 != as2 {
		return fmt.Errorf("after same-password CRLF change: AS_REQ delta want 0, got %d", as3-as2)
	}
	// Correct password clears the latch and logs in once.
	if err := os.WriteFile(pw, []byte(k.Password+"\n"), 0o600); err != nil {
		return err
	}
	m, err = sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("after correct password: status want 200, got %d body %q", m.StatusCode, string(m.Body))
	}
	as4, _ := k.ASReqs()
	if as4-as3 != 2 {
		return fmt.Errorf("after corrected password: AS_REQ delta want 2, got %d", as4-as3)
	}
	logs := string(p.Stderr())
	if !strings.Contains(logs, "KDC rejected the configured password; refusing Kerberos logins until the password changes") {
		return fmt.Errorf("stderr missing rejection warning:\n%s", tailLines(logs, 20))
	}
	if !strings.Contains(logs, "password changed; resuming Kerberos logins") {
		return fmt.Errorf("stderr missing password-changed Info log:\n%s", tailLines(logs, 20))
	}
	if strings.Contains(logs, "wrong-password") {
		return errors.New("stderr leaked the configured password")
	}
	if strings.Contains(logs, pw) {
		return errors.New("stderr leaked the password file path")
	}
	return nil
}

func runCachedTicketReuse(ctx context.Context, cc *CaseContext) error {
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
	for i := 0; i < 2; i++ {
		m, err := sendRequestAndRead(p.Addr, testGET)
		if err != nil {
			return err
		}
		if m.StatusCode != 200 {
			return fmt.Errorf("request %d: status want 200, got %d body %q", i+1, m.StatusCode, string(m.Body))
		}
	}
	as, _ := k.ASReqs()
	tgs, _ := k.TGSReqs()
	if as != 2 {
		return fmt.Errorf("two requests with usable TGT: AS_REQ lines want 2 (one login), got %d", as)
	}
	if tgs > 1 {
		return fmt.Errorf("two requests with usable TGT: TGS_REQ lines want <=1, got %d", tgs)
	}
	reqs := up.Requests()
	if len(reqs) < 2 {
		return fmt.Errorf("upstream saw %d requests, want 2", len(reqs))
	}
	t1 := reqs[0].Joined("Proxy-Authorization")
	t2 := reqs[1].Joined("Proxy-Authorization")
	if t1 == t2 || !strings.HasPrefix(t1, "Negotiate ") || !strings.HasPrefix(t2, "Negotiate ") {
		return fmt.Errorf("tokens: want two different Negotiate tokens, got %q and %q", t1, t2)
	}
	// Change KDC password while TGT is valid; no background login may occur.
	if err := k.SetPassword("different-password"); err != nil {
		return err
	}
	time.Sleep(500 * time.Millisecond)
	asMid, _ := k.ASReqs()
	if asMid != as {
		return fmt.Errorf("idle wait after password change: AS_REQ delta want 0, got %d", asMid-as)
	}
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("request with cached TGT after KDC password change: status %d body %q", m.StatusCode, string(m.Body))
	}
	asEnd, _ := k.ASReqs()
	if asEnd != as {
		return fmt.Errorf("cached TGT request after password change: AS_REQ delta want 0, got %d", asEnd-as)
	}
	return nil
}

func runBreakerOpen(ctx context.Context, cc *CaseContext) error {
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
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-file", pw, "-cb-threshold", "3", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	base, _ := k.ASReqs()
	// Use a distinct wrong password for each attempt so the rejection latch
	// (FEAT-AUTH-6) does not stop the breaker from seeing three inner failures.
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
			return fmt.Errorf("attempt %d: want 502 credential body, got %d %q", i+1, m.StatusCode, string(m.Body))
		}
		as, _ := k.ASReqs()
		if as-base != 2*(i+1) {
			return fmt.Errorf("attempt %d: AS_REQ lines want %d, got %d", i+1, 2*(i+1), as-base)
		}
	}
	asAfter, _ := k.ASReqs()
	// Fourth request while open must not reach KDC and must carry breaker body.
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if err := expectProxyError(m, 502, "proxy_internal_error", breakerErrBody); err != nil {
		return fmt.Errorf("breaker-open request: %w", err)
	}
	asOpen, _ := k.ASReqs()
	if asOpen != asAfter {
		return fmt.Errorf("breaker-open request reached KDC: AS_REQ delta %d", asOpen-asAfter)
	}
	return nil
}

func runBreakerProbe(ctx context.Context, cc *CaseContext) error {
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
	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-file", pw, "-cb-threshold", "1", "-cb-timeout", "250ms")
	if err != nil {
		return err
	}
	defer p.Stop()
	if m, err := sendRequestAndRead(p.Addr, testGET); err != nil || m.StatusCode != 502 || string(m.Body) != credentialErrBody {
		return fmt.Errorf("trip breaker: err=%v m=%v", err, m)
	}
	as1, _ := k.ASReqs()
	if as1 != 2 {
		return fmt.Errorf("after trip: AS_REQ want 2, got %d", as1)
	}
	if m, err := sendRequestAndRead(p.Addr, testGET); err != nil || m.StatusCode != 502 {
		return fmt.Errorf("open rejection: err=%v m=%v", err, m)
	}
	as2, _ := k.ASReqs()
	if as2 != as1 {
		return fmt.Errorf("open rejection reached KDC: AS_REQ delta %d", as2-as1)
	}
	time.Sleep(400 * time.Millisecond)
	// Successful probe closes the circuit.
	if err := os.WriteFile(pw, []byte(k.Password+"\n"), 0o600); err != nil {
		return err
	}
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("half-open probe success: status want 200, got %d body %q", m.StatusCode, string(m.Body))
	}
	as3, _ := k.ASReqs()
	if as3-as2 != 2 {
		return fmt.Errorf("probe success: AS_REQ delta want 2, got %d", as3-as2)
	}
	// Next request uses cached ticket, no further login.
	if m, err := sendRequestAndRead(p.Addr, testGET); err != nil || m.StatusCode != 200 {
		return fmt.Errorf("after probe close: err=%v m=%v", err, m)
	}
	as4, _ := k.ASReqs()
	if as4 != as3 {
		return fmt.Errorf("after probe close: AS_REQ delta want 0, got %d", as4-as3)
	}

	// Failing probe reopens the breaker for another timeout.
	k2, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k2.Stop()
	up2, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up2.Close()
	pw2, err := copyPasswordFile(k2, "wrong-password-1\n", 0o600)
	if err != nil {
		return err
	}
	p2, err := cc.startProxy(ctx, k2, up2.Addr, nil, "-password-file", pw2, "-cb-threshold", "1", "-cb-timeout", "250ms")
	if err != nil {
		return err
	}
	defer p2.Stop()
	if m, err := sendRequestAndRead(p2.Addr, testGET); err != nil || m.StatusCode != 502 {
		return fmt.Errorf("second breaker trip: err=%v m=%v", err, m)
	}
	asA, _ := k2.ASReqs()
	time.Sleep(400 * time.Millisecond)
	// Distinct wrong password bypasses the rejection latch for the probe.
	if err := os.WriteFile(pw2, []byte("wrong-password-2\n"), 0o600); err != nil {
		return err
	}
	m2, err := sendRequestAndRead(p2.Addr, testGET)
	if err != nil {
		return err
	}
	if m2.StatusCode != 502 || string(m2.Body) != credentialErrBody {
		return fmt.Errorf("failing probe: want credential body, got %d %q", m2.StatusCode, string(m2.Body))
	}
	asB, _ := k2.ASReqs()
	if asB-asA != 2 {
		return fmt.Errorf("failing probe: AS_REQ delta want 2, got %d", asB-asA)
	}
	m3, err := sendRequestAndRead(p2.Addr, testGET)
	if err != nil {
		return err
	}
	if m3.StatusCode != 502 || string(m3.Body) != breakerErrBody {
		return fmt.Errorf("after failing probe: want breaker open body, got %d %q", m3.StatusCode, string(m3.Body))
	}
	asC, _ := k2.ASReqs()
	if asC != asB {
		return fmt.Errorf("after failing probe reopen: AS_REQ delta want 0, got %d", asC-asB)
	}
	return nil
}

// runBreakerProbeConcurrent releases many clients at once when the breaker is
// ready to probe. Exactly one may try to log in; the rest see it open.
func runBreakerProbeConcurrent(ctx context.Context, cc *CaseContext) error {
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
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-file", pw, "-cb-threshold", "1", "-cb-timeout", "1s")
	if err != nil {
		return err
	}
	defer p.Stop()
	if m, err := sendRequestAndRead(p.Addr, testGET); err != nil || m.StatusCode != 502 || string(m.Body) != credentialErrBody {
		return fmt.Errorf("trip breaker: err=%v m=%v", err, m)
	}
	time.Sleep(1200 * time.Millisecond)
	// A new wrong password gets past the rejected-password latch.
	if err := os.WriteFile(pw, []byte("wrong-password-2\n"), 0o600); err != nil {
		return err
	}
	const n = 8
	bodies := make([]string, n)
	errs := make([]error, n)
	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-release
			m, err := sendRequestAndRead(p.Addr, testGET)
			if err != nil {
				errs[i] = err
				return
			}
			bodies[i] = string(m.Body)
		})
	}
	close(release)
	wg.Wait()
	var probes, open int
	for i := range n {
		switch {
		case errs[i] != nil:
			return fmt.Errorf("client %d: %w", i, errs[i])
		case bodies[i] == credentialErrBody:
			probes++
		case bodies[i] == breakerErrBody:
			open++
		}
	}
	if probes != 1 || open != n-1 {
		return fmt.Errorf("half-open: want 1 login attempt and %d breaker-open replies, got %d and %d", n-1, probes, open)
	}
	return nil
}

func runBreakerBurst(ctx context.Context, cc *CaseContext) error {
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
	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-file", pw, "-cb-threshold", "3", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	base, _ := k.ASReqs()
	const n = 10
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m, err := sendRequestAndRead(p.Addr, testGET)
			if err != nil {
				errs[i] = err
				return
			}
			if m.StatusCode != 502 {
				errs[i] = fmt.Errorf("client %d: status want 502, got %d", i, m.StatusCode)
			}
		}(i)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	as, _ := k.ASReqs()
	if as-base > 6 {
		return fmt.Errorf("concurrent burst: AS_REQ lines %d > threshold*2 (6)", as-base)
	}
	if as-base < 2 {
		return fmt.Errorf("concurrent burst: AS_REQ lines %d, expected at least one login attempt", as-base)
	}
	return nil
}

func runBreakerBoundary(ctx context.Context, cc *CaseContext) error {
	// Boundary values accepted: start a proxy with min/max threshold and tiny timeout.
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
	for _, flags := range [][]string{
		{"-cb-threshold", "1", "-cb-timeout", "1ns"},
		{"-cb-threshold", "4294967295", "-cb-timeout", "1s"},
	} {
		p, err := cc.startProxy(ctx, k, up.Addr, nil, flags...)
		if err != nil {
			return fmt.Errorf("flags %v: %w", flags, err)
		}
		if _, err := WaitPseudonym(ctx, p); err != nil {
			_ = p.Stop()
			return err
		}
		_ = p.Stop()
	}
	return nil
}

func runAuthNonPreauthRetried(ctx context.Context, cc *CaseContext) error {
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
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-file", pw, "-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	base, _ := k.ASReqs()
	// Make the password file unreadable by renaming it: this is a credential
	// failure that is not KDC_ERR_PREAUTH_FAILED, so it must not latch.
	gone := pw + ".gone"
	if err := os.Rename(pw, gone); err != nil {
		return err
	}
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if err := expectProxyError(m, 502, "proxy_internal_error", credentialErrBody); err != nil {
		return err
	}
	if as, _ := k.ASReqs(); as != base {
		return fmt.Errorf("unreadable password file unexpectedly reached KDC: AS_REQ delta %d", as-base)
	}
	// Restore the correct password file: the next request must retry and succeed.
	if err := os.Rename(gone, pw); err != nil {
		return err
	}
	m, err = sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("after restoring password file: status want 200, got %d body %q", m.StatusCode, string(m.Body))
	}
	if as, _ := k.ASReqs(); as-base != 2 {
		return fmt.Errorf("after restoring password file: AS_REQ delta want 2, got %d", as-base)
	}
	if strings.Contains(string(p.Stderr()), "KDC rejected the configured password") {
		return errors.New("non-PREAUTH failure was wrongly latched as password rejection")
	}
	return nil
}

func init() {
	registerCLISpecs()
	registerCoded(CodedCase{ID: "auth-token-valid", Catalogue: "FEAT-AUTH-1", Catches: "sends missing/malformed/non-SPNEGO token or bad Negotiate spacing", Run: runAuthTokenValid})
	registerCoded(CodedCase{ID: "auth-credential-body", Catalogue: "FEAT-AUTH-2.wire", Catches: "credential failure does not return the exact 502 credential body or leaks upstream request", Run: runCredentialFailure})
	registerCoded(CodedCase{ID: "errors-credential-body", Catalogue: "FEAT-ERRORS-5", Catches: "credential failure error body/header/length wrong", Run: runCredentialFailure})
	registerCoded(CodedCase{ID: "errors-negotiation-body", Catalogue: "FEAT-ERRORS-6", Catches: "negotiation failure error body wrong", Run: runNegotiationFailure})
	registerCoded(CodedCase{ID: "auth-password-file", Catalogue: "FEAT-AUTH-4", Catches: "accepts insecure/missing password file, non-terminal stdin, or fails trailing CRLF", Run: runPasswordFileHandling})
	registerCoded(CodedCase{ID: "auth-lockout-corrected-file", Catalogue: "FEAT-AUTH-6", Catches: "keeps sending KDC logins after PREAUTH_FAILED or does not resume after password change", Run: runLockoutAndCorrectedFile})
	registerCoded(CodedCase{ID: "auth-lockout-logs", Catalogue: "FEAT-LOG-6", Catches: "missing/repeated rejection warnings or leaks password/path", Run: runLockoutAndCorrectedFile})
	registerCoded(CodedCase{ID: "auth-non-preauth-retried", Catalogue: "FEAT-AUTH-7.wire", Catches: "latches non-PREAUTH credential failures instead of retrying", Run: runAuthNonPreauthRetried})
	registerCoded(CodedCase{ID: "auth-cached-ticket-reuse", Catalogue: "FEAT-AUTH-8.wire", Catches: "logs in repeatedly with valid TGT or runs background login after KDC password change", Run: runCachedTicketReuse})
	registerCoded(CodedCase{ID: "breaker-open", Catalogue: "FEAT-BREAKER-1.wire", Catches: "does not open after threshold, keeps logging in while open, or fails to reset on success", Run: runBreakerOpen})
	registerCoded(CodedCase{ID: "errors-breaker-open-body", Catalogue: "FEAT-ERRORS-7", Catches: "breaker-open body/headers wrong", Run: runBreakerOpen})
	registerCoded(CodedCase{ID: "breaker-probe", Catalogue: "FEAT-BREAKER-2.wire", Catches: "does not allow one probe after timeout, probe success does not close, failing probe does not reopen", Run: runBreakerProbe})
	registerCoded(CodedCase{ID: "breaker-probe-concurrent", Catalogue: "FEAT-BREAKER-2.wire", Catches: "admits more than one login while half-open", Run: runBreakerProbeConcurrent})
	registerCoded(CodedCase{ID: "breaker-concurrent-burst", Catalogue: "FEAT-BREAKER-3.wire", Catches: "concurrent burst sends more than threshold KDC logins", Run: runBreakerBurst})
	registerCoded(CodedCase{ID: "breaker-cli-boundaries", Catalogue: "FEAT-BREAKER-4.wire", Catches: "rejects boundary breaker values or fails to start", Run: runBreakerBoundary})
}
