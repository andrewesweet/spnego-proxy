package contract

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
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
	if len(m.Values("Retry-After")) != 0 {
		return fmt.Errorf("Retry-After: want absent, got %q", m.Joined("Retry-After"))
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
	k, err := env.StartKDC(ctx)
	if err != nil {
		return nil, notMeasured("start the KDC: %w", err)
	}
	return k, nil
}

// verifyNegotiateHeader checks one Proxy-Authorization value the same way
// for every request that must carry a real SPNEGO token.
func verifyNegotiateHeader(k *env.KDC, auth, where string) (string, error) {
	if !strings.HasPrefix(auth, "Negotiate ") {
		return "", fmt.Errorf("%s: Proxy-Authorization prefix: want `Negotiate `, got %q", where, auth)
	}
	tok := strings.TrimPrefix(auth, "Negotiate ")
	raw, err := base64.StdEncoding.DecodeString(tok)
	if err != nil {
		return "", fmt.Errorf("%s: token base64: %w", where, err)
	}
	if len(raw) == 0 || raw[0] != 0x60 {
		return "", fmt.Errorf("%s: token DER: want leading 0x60, got %x", where, raw[:min(len(raw), 4)])
	}
	if !bytes.Contains(raw, []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}) {
		return "", fmt.Errorf("%s: token does not contain SPNEGO OID 1.3.6.1.5.5.2", where)
	}
	principal, err := env.VerifyToken(k, tok)
	if err != nil {
		return "", fmt.Errorf("%s: token rejected by MIT GSSAPI: %w", where, err)
	}
	if principal != "alice@TEST.LOCAL" {
		return "", fmt.Errorf("%s: principal: want alice@TEST.LOCAL, got %q", where, principal)
	}
	return tok, nil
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
	if _, err := verifyNegotiateHeader(k, reqs[0].Joined("Proxy-Authorization"), "GET"); err != nil {
		return err
	}
	return nil
}

func runAuthGetConnectTokens(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	up.OnRequest = func(req *Message) []byte {
		if req.Method == "CONNECT" {
			return []byte("HTTP/1.1 200 Connection Established\r\n\r\n")
		}
		return nil
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-connect-ports", "443")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	raw := "GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n\r\n" +
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
	if _, err := conn.Write([]byte(raw)); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	getResp, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("GET response: %w", err)
	}
	if getResp.StatusCode != 200 {
		return fmt.Errorf("GET status: want 200, got %d body=%q", getResp.StatusCode, string(getResp.Body))
	}
	connectResp, err := ReadResponse(br, true)
	if err != nil {
		return fmt.Errorf("CONNECT response: %w", err)
	}
	if connectResp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d body=%q", connectResp.StatusCode, string(connectResp.Body))
	}
	reqs := up.Requests()
	var getReq, connectReq *Message
	for _, r := range reqs {
		switch r.Method {
		case "GET":
			if getReq == nil {
				getReq = r
			}
		case "CONNECT":
			if connectReq == nil {
				connectReq = r
			}
		}
	}
	if getReq == nil {
		return errors.New("upstream received no GET")
	}
	if connectReq == nil {
		return errors.New("upstream received no CONNECT")
	}
	if got := up.Connections(); got != 2 {
		return fmt.Errorf("upstream connections: want 2 (fresh CONNECT connection), got %d", got)
	}
	getTok, err := verifyNegotiateHeader(k, getReq.Joined("Proxy-Authorization"), "GET")
	if err != nil {
		return err
	}
	connectTok, err := verifyNegotiateHeader(k, connectReq.Joined("Proxy-Authorization"), "CONNECT")
	if err != nil {
		return err
	}
	if getTok == connectTok {
		return errors.New("GET and CONNECT carry the same Proxy-Authorization token, want a fresh token")
	}
	_, err = oneLogin(relay, kdcCount{}, "GET and CONNECT")
	return err
}

func runCredentialFailure(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-password-file", pw)
	if err != nil {
		return err
	}
	defer p.Stop()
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
	_, err = oneLogin(relay, kdcCount{}, "a wrong password")
	return err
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
	loginOK := func(k *env.KDC, up *RecordingUpstream, content string, mode os.FileMode, what string) error {
		pw, err := copyPasswordFile(k, content, mode)
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		p, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-file", pw)
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		m, err := sendRequestAndRead(p.Addr, testGET)
		stopErr := p.Stop()
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		if m.StatusCode != 200 {
			return fmt.Errorf("%s: status want 200, got %d body %q", what, m.StatusCode, string(m.Body))
		}
		if stopErr != nil {
			return fmt.Errorf("%s: stop: %w", what, stopErr)
		}
		return nil
	}
	// Accepted modes and trailing CR/LF forms must all actually log in.
	accepted := []struct {
		what    string
		content string
		mode    os.FileMode
	}{
		{"0600", k.Password, 0o600},
		{"0400", k.Password, 0o400},
		{"trailing CR", k.Password + "\r", 0o600},
		{"trailing LF", k.Password + "\n", 0o600},
		{"trailing CRLF", k.Password + "\r\n", 0o600},
		{"trailing several CR/LF", k.Password + "\r\n\n\r\r\n", 0o600},
	}
	for _, tc := range accepted {
		if err := loginOK(k, up, tc.content, tc.mode, tc.what); err != nil {
			return err
		}
	}
	// Modes with any group or other bit are rejected at startup.
	refusedModes := []os.FileMode{0o640, 0o644, 0o620, 0o604, 0o602, 0o660}
	refuseDir, err := os.MkdirTemp("", "lab-pw-refuse-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(refuseDir)
	for _, mode := range refusedModes {
		pwBad, err := writePasswordTemp(refuseDir, k.Password, mode)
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
			return fmt.Errorf("mode %04o: want exit 1 with insecure permissions, got exit %d stderr %q", mode, code, errText)
		}
	}
	// Missing file rejected.
	code, _, errText, err := runBinary(ctx, cc.Bin, nil,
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
	// A file of 4096 bytes is the largest that is accepted. Needs a principal
	// with that password.
	const maxPasswordFileSize = 4096
	longPassword := strings.Repeat("long-password-", maxPasswordFileSize/len("long-password-"))
	longPassword += strings.Repeat("x", maxPasswordFileSize-len(longPassword))
	kLong, err := env.StartKDCWithOptions(ctx, env.KDCOptions{Password: longPassword})
	if err != nil {
		return fmt.Errorf("KDC cannot take a %d-byte password: %w", len(longPassword), err)
	}
	defer kLong.Stop()
	upLong, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer upLong.Close()
	if err := loginOK(kLong, upLong, longPassword, 0o600, "password file of 4096 bytes"); err != nil {
		return err
	}
	pwOver, err := writePasswordTemp(refuseDir, longPassword+"\n", 0o600)
	if err != nil {
		return err
	}
	code, _, errText, err = runBinary(ctx, cc.Bin, nil,
		"-addr", "127.0.0.1:0", "-proxy", "127.0.0.1:1",
		"-config", k.Krb5Conf, "-user", k.User, "-realm", k.Realm, "-password-file", pwOver)
	if err != nil {
		return err
	}
	if code != 1 || !strings.Contains(errText, "larger than 4096 bytes") {
		return fmt.Errorf("password file of 4097 bytes: want exit 1 with `larger than 4096 bytes`, got exit %d stderr %q", code, errText)
	}
	return nil
}

func runLockoutAndCorrectedFile(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-password-file", pw, "-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	// First attempt reaches KDC and is rejected.
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if err := expectProxyError(m, 502, "proxy_internal_error", credentialErrBody); err != nil {
		return fmt.Errorf("first wrong-password attempt: %w", err)
	}
	seen, err := oneLogin(relay, kdcCount{}, "the first wrong password")
	if err != nil {
		return err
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
	if err := silentKDC(ctx, relay, seen, "while the password is stopped"); err != nil {
		return err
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
	if err := silentKDC(ctx, relay, seen, "after the same password was written with CRLF"); err != nil {
		return err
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
	if _, err := oneLogin(relay, seen, "the corrected password"); err != nil {
		return err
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
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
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
	seen, err := oneLogin(relay, kdcCount{}, "two requests with a usable TGT")
	if err != nil {
		return err
	}
	if seen.tgs != 1 {
		return fmt.Errorf("two requests with a usable TGT: %d TGS requests, want 1", seen.tgs)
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
	if err := silentKDC(ctx, relay, seen, "idle after the password was changed at the KDC"); err != nil {
		return err
	}
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("request with cached TGT after KDC password change: status %d body %q", m.StatusCode, string(m.Body))
	}
	return silentKDC(ctx, relay, seen, "a request with the held ticket after the password was changed at the KDC")
}

// runCachedTicketRefresh checks the 5/6 lifetime refresh point: a request
// before it reuses the TGT with no AS exchange, and one after it logs in once.
func runCachedTicketRefresh(ctx context.Context, cc *CaseContext) error {
	// MIT's GSS library tries to renew a ticket that has less than 30 s left
	// when a credential is first used, and asks the KDC twice for nothing. The
	// extra seconds keep a slow login clear of that limit.
	const lifetime = 36 * time.Second
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{TicketLifetime: lifetime})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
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
	tStart := time.Now()
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("first request: status want 200, got %d body=%q", m.StatusCode, string(m.Body))
	}
	tResp := time.Now()
	seen, err := oneLogin(relay, kdcCount{}, "first request")
	if err != nil {
		return err
	}
	if seen.tgs != 1 {
		return fmt.Errorf("first request: %d TGS requests, want 1", seen.tgs)
	}
	// Before the 5/6 refresh point: no new AS exchange. Sample close to the
	// deadline so a proxy that refreshes early (for example at half the
	// lifetime) is caught. Kerberos times have one-second granularity, so
	// 27 s after the first login is safely before the 30 s refresh point.
	if err := sleepCtx(ctx, time.Until(tStart.Add(27*time.Second))); err != nil {
		return err
	}
	m, err = sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("before refresh: status want 200, got %d body=%q", m.StatusCode, string(m.Body))
	}
	if err := silentKDC(ctx, relay, seen, "a request before 5/6 of the lifetime of the TGT"); err != nil {
		return err
	}
	newTGTs := func() int { return relay.ASGranted() + relay.RenewGranted() }
	before, asked := newTGTs(), askedTGT(relay)
	// After 5/6 of the ticket lifetime, but while the TGT is still valid.
	// Aim at the middle of the window between the latest refresh point and
	// the earliest possible expiry so scheduling jitter cannot cross either.
	latestRefresh := tResp.Add(lifetime * 5 / 6)
	earliestExpiry := tStart.Add(lifetime - time.Second)
	window := earliestExpiry.Sub(latestRefresh)
	if window < 1500*time.Millisecond {
		return notMeasured("only %s between the latest refresh and the earliest end of the TGT", window)
	}
	afterAt := latestRefresh.Add(window / 2)
	if err := sleepCtx(ctx, time.Until(afterAt)); err != nil {
		return err
	}
	due := time.Now()
	m, err = sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("after refresh: status want 200, got %d body=%q", m.StatusCode, string(m.Body))
	}
	// The refresh runs beside the traffic, and it is a login or a renewal of
	// the TGT (BREAKER-6 (e), (f)).
	if err := newTicketGranted(ctx, relay, due, 2*time.Second, "a request after 5/6 of the lifetime of the TGT",
		func() bool { return askedTGT(relay) > asked }, func() bool { return newTGTs() > before }); err != nil {
		return fmt.Errorf("%w; KDC log: %s", err, k.LogTail(10))
	}
	if n := newTGTs() - before; n != 1 {
		return fmt.Errorf("after 5/6 of the lifetime of the TGT: %d new TGTs, want 1", n)
	}
	return nil
}

func runBreakerOpen(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, "wrong-password-1\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-password-file", pw, "-cb-threshold", "3", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	var seen kdcCount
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
		if seen, err = oneLogin(relay, seen, fmt.Sprintf("attempt %d", i+1)); err != nil {
			return err
		}
	}
	// Fourth request while open must not reach KDC and must carry breaker body.
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if err := expectProxyError(m, 502, "proxy_internal_error", breakerErrBody); err != nil {
		return fmt.Errorf("breaker-open request: %w", err)
	}
	return silentKDC(ctx, relay, seen, "a request while the breaker is open")
}

func runBreakerProbe(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-password-file", pw, "-cb-threshold", "1", "-cb-timeout", "2s")
	if err != nil {
		return err
	}
	defer p.Stop()
	if m, err := sendRequestAndRead(p.Addr, testGET); err != nil || m.StatusCode != 502 || string(m.Body) != credentialErrBody {
		return fmt.Errorf("trip breaker: err=%v m=%v", err, m)
	}
	seen, err := oneLogin(relay, kdcCount{}, "trip breaker")
	if err != nil {
		return err
	}
	if m, err := sendRequestAndRead(p.Addr, testGET); err != nil || m.StatusCode != 502 {
		return fmt.Errorf("open rejection: err=%v m=%v", err, m)
	}
	if err := silentKDC(ctx, relay, seen, "a request while the breaker is open"); err != nil {
		return err
	}
	time.Sleep(2300 * time.Millisecond)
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
	if seen, err = oneLogin(relay, seen, "probe success"); err != nil {
		return err
	}
	// Next request uses cached ticket, no further login.
	if m, err := sendRequestAndRead(p.Addr, testGET); err != nil || m.StatusCode != 200 {
		return fmt.Errorf("after probe close: err=%v m=%v", err, m)
	}
	if err := silentKDC(ctx, relay, seen, "a request after the probe"); err != nil {
		return err
	}

	// Failing probe reopens the breaker for another timeout.
	k2, relay2, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k2.Stop()
	defer relay2.Close()
	up2, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up2.Close()
	pw2, err := copyPasswordFile(k2, "wrong-password-1\n", 0o600)
	if err != nil {
		return err
	}
	p2, err := cc.startProxyNoProofLimit(ctx, k2, up2.Addr, "-password-file", pw2, "-cb-threshold", "1", "-cb-timeout", "2s")
	if err != nil {
		return err
	}
	defer p2.Stop()
	if m, err := sendRequestAndRead(p2.Addr, testGET); err != nil || m.StatusCode != 502 {
		return fmt.Errorf("second breaker trip: err=%v m=%v", err, m)
	}
	seen = countKDC(relay2)
	time.Sleep(2300 * time.Millisecond)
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
	if seen, err = oneLogin(relay2, seen, "failing probe"); err != nil {
		return err
	}
	m3, err := sendRequestAndRead(p2.Addr, testGET)
	if err != nil {
		return err
	}
	if m3.StatusCode != 502 || string(m3.Body) != breakerErrBody {
		return fmt.Errorf("after failing probe: want breaker open body, got %d %q", m3.StatusCode, string(m3.Body))
	}
	return silentKDC(ctx, relay2, seen, "a request after the failing probe")
}

// runBreakerProbeSuccessConcurrent checks the ruled half-open policy: callers
// arriving while the probe runs wait for it, and when the probe succeeds every
// caller succeeds with the single probe login shared between them.
func runBreakerProbeSuccessConcurrent(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, "wrong-password-1\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-password-file", pw, "-cb-threshold", "3", "-cb-timeout", "2s")
	if err != nil {
		return err
	}
	defer p.Stop()
	var seen kdcCount
	// Distinct wrong passwords keep the rejection latch from hiding failures
	// from the breaker, as in the other breaker cases.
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
		if seen, err = oneLogin(relay, seen, fmt.Sprintf("trip attempt %d", i+1)); err != nil {
			return err
		}
	}
	// Confirm the breaker is open before waiting for the timeout.
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if err := expectProxyError(m, 502, "proxy_internal_error", breakerErrBody); err != nil {
		return fmt.Errorf("breaker-open confirmation: %w", err)
	}
	if err := silentKDC(ctx, relay, seen, "a request while the breaker is open"); err != nil {
		return err
	}
	// Wait past -cb-timeout with ample slack, then restore working credentials.
	if err := sleepCtx(ctx, 2300*time.Millisecond); err != nil {
		return err
	}
	if err := os.WriteFile(pw, []byte(k.Password+"\n"), 0o600); err != nil {
		return err
	}
	// Pre-dial five separate connections and release all requests together so
	// they reach the half-open probe concurrently.
	const n = 5
	conns := make([]net.Conn, n)
	defer func() {
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	for i := range n {
		c, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
		if err != nil {
			return fmt.Errorf("dial client %d: %w", i+1, err)
		}
		conns[i] = c
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	}
	start := make(chan struct{})
	statuses := make([]int, n)
	bodies := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			c := conns[i]
			if _, err := io.WriteString(c, testGET); err != nil {
				errs[i] = fmt.Errorf("write: %w", err)
				return
			}
			br := bufio.NewReader(c)
			m, err := ReadResponse(br, false)
			if err != nil {
				errs[i] = fmt.Errorf("read response: %w", err)
				return
			}
			statuses[i] = m.StatusCode
			bodies[i] = string(m.Body)
		})
	}
	close(start)
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			return fmt.Errorf("client %d: %w", i+1, errs[i])
		}
		if statuses[i] != 200 || bodies[i] != "OK" {
			return fmt.Errorf("client %d: want 200 OK, got %d %q", i+1, statuses[i], bodies[i])
		}
	}
	// Nothing reached the upstream before the probe.
	reqs := up.Requests()
	if len(reqs) != n {
		return fmt.Errorf("concurrent half-open recovery: upstream got %d requests, want %d", len(reqs), n)
	}
	tokens := map[string]bool{}
	for i, req := range reqs {
		tok, err := verifyNegotiateHeader(k, req.Joined("Proxy-Authorization"), fmt.Sprintf("request %d after the probe", i+1))
		if err != nil {
			return err
		}
		tokens[tok] = true
	}
	if len(tokens) != n {
		return fmt.Errorf("concurrent half-open recovery: %d requests shared %d tokens", n, len(tokens))
	}
	_, err = oneLogin(relay, seen, "concurrent half-open recovery")
	return err
}

// runBreakerProbeConcurrent releases many clients at once when the breaker is
// ready to probe. Exactly one may try to log in; the rest see it open.
func runBreakerProbeConcurrent(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, "wrong-password-1\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-password-file", pw, "-cb-threshold", "1", "-cb-timeout", "2s")
	if err != nil {
		return err
	}
	defer p.Stop()
	if m, err := sendRequestAndRead(p.Addr, testGET); err != nil || m.StatusCode != 502 || string(m.Body) != credentialErrBody {
		return fmt.Errorf("trip breaker: err=%v m=%v", err, m)
	}
	time.Sleep(2300 * time.Millisecond)
	seen := countKDC(relay)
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
	// The requests that waited for the probe may be refused for its failure or
	// for the breaker that it opened again. The KDC shows how many logins ran.
	if probes < 1 || probes+open != n {
		return fmt.Errorf("half-open: want %d refusals with the credential or the breaker-open body, got %d and %d", n, probes, open)
	}
	_, err = oneLogin(relay, seen, fmt.Sprintf("%d requests for one probe", n))
	return err
}

func runBreakerBurst(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-password-file", pw, "-cb-threshold", "3", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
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
	if n := countKDC(relay).proofs; n < 1 || n > 3 {
		return fmt.Errorf("concurrent burst: %d different proofs reached the KDC, want between 1 and the threshold of 3", n)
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
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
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
	if err := silentKDC(ctx, relay, kdcCount{}, "a request without a password file"); err != nil {
		return err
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
	if _, err := oneLogin(relay, kdcCount{}, "after restoring the password file"); err != nil {
		return err
	}
	if strings.Contains(string(p.Stderr()), "KDC rejected the configured password") {
		return errors.New("non-PREAUTH failure was wrongly latched as password rejection")
	}
	return nil
}

func init() {
	registerCLISpecs()
	registerCoded(CodedCase{ID: "auth-token-valid", Catalogue: "FEAT-AUTH-1", Catches: "sends missing/malformed/non-SPNEGO token or bad Negotiate spacing", Run: runAuthTokenValid})
	registerCoded(CodedCase{ID: "auth-get-connect-tokens", Catalogue: "FEAT-AUTH-1", Parallel: true, Catches: "sends a dummy or reused token on CONNECT, or logs in twice for GET and CONNECT", Run: runAuthGetConnectTokens})
	registerCoded(CodedCase{ID: "tunnel-4-get-connect-tokens", Catalogue: "FEAT-TUNNEL-4", Parallel: true, Catches: "reuses GET token or upstream connection on CONNECT, or logs in twice for GET and CONNECT", Run: runAuthGetConnectTokens})
	registerCoded(CodedCase{ID: "auth-credential-body", Catalogue: "FEAT-AUTH-2.wire", Catches: "credential failure does not return the exact 502 credential body or leaks upstream request", Run: runCredentialFailure})
	registerCoded(CodedCase{ID: "errors-credential-body", Catalogue: "FEAT-ERRORS-5", Catches: "credential failure error body/header/length wrong", Run: runCredentialFailure})
	registerCoded(CodedCase{ID: "errors-negotiation-body", Catalogue: "FEAT-ERRORS-6", Catches: "negotiation failure error body wrong", Run: runNegotiationFailure})
	registerCoded(CodedCase{ID: "auth-password-file", Catalogue: "FEAT-AUTH-4", Parallel: true, Catches: "accepts insecure/missing password file, rejects valid modes, mishandles trailing CR/LF, or accepts a file of more than 4096 bytes", Run: runPasswordFileHandling})
	registerCoded(CodedCase{ID: "auth-lockout-corrected-file", Catalogue: "FEAT-AUTH-6", Catches: "keeps sending KDC logins after PREAUTH_FAILED or does not resume after password change", Run: runLockoutAndCorrectedFile})
	registerCoded(CodedCase{ID: "auth-lockout-logs", Catalogue: "FEAT-LOG-6", Catches: "missing/repeated rejection warnings or leaks password/path", Run: runLockoutAndCorrectedFile})
	registerCoded(CodedCase{ID: "auth-non-preauth-retried", Catalogue: "FEAT-AUTH-7.wire", Catches: "latches non-PREAUTH credential failures instead of retrying", Run: runAuthNonPreauthRetried})
	registerCoded(CodedCase{ID: "auth-cached-ticket-reuse", Catalogue: "FEAT-AUTH-8.wire", Catches: "logs in repeatedly with valid TGT, does not acquire exactly one TGS, or runs background login after KDC password change", Run: runCachedTicketReuse})
	registerCoded(CodedCase{ID: "auth-cached-ticket-refresh", Catalogue: "FEAT-AUTH-8.wire", Parallel: true, Catches: "re-logs in before 5/6 of the TGT lifetime or fails to re-login after it", Run: runCachedTicketRefresh})
	registerCoded(CodedCase{ID: "breaker-open", Catalogue: "FEAT-BREAKER-1.wire", Catches: "does not open after threshold, keeps logging in while open, or fails to reset on success", Run: runBreakerOpen})
	registerCoded(CodedCase{ID: "errors-breaker-open-body", Catalogue: "FEAT-ERRORS-7", Catches: "breaker-open body/headers wrong", Run: runBreakerOpen})
	registerCoded(CodedCase{ID: "breaker-probe", Catalogue: "FEAT-BREAKER-2.wire", Catches: "does not allow one probe after timeout, probe success does not close, failing probe does not reopen", Run: runBreakerProbe})
	registerCoded(CodedCase{ID: "breaker-probe-concurrent", Catalogue: "FEAT-BREAKER-2.wire", Catches: "admits more than one login while half-open", Run: runBreakerProbeConcurrent})
	registerCoded(CodedCase{ID: "breaker-probe-success-concurrent", Catalogue: "FEAT-BREAKER-2.wire", Parallel: true, Catches: "rejects or fails callers waiting on a successful half-open probe, or performs more than one probe login", Run: runBreakerProbeSuccessConcurrent})
	registerCoded(CodedCase{ID: "breaker-concurrent-burst", Catalogue: "FEAT-BREAKER-3.wire", Catches: "concurrent burst sends more than threshold KDC logins", Run: runBreakerBurst})
	registerCoded(CodedCase{ID: "breaker-concurrent-probe-success", Catalogue: "FEAT-BREAKER-3.wire", Parallel: true, Catches: "rejects or fails callers waiting on a successful half-open probe, or performs more than one probe login", Run: runBreakerProbeSuccessConcurrent})
	registerCoded(CodedCase{ID: "breaker-cli-boundaries", Catalogue: "FEAT-BREAKER-4.wire", Catches: "rejects boundary breaker values or fails to start", Run: runBreakerBoundary})
}
