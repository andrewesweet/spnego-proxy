package contract

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"
)

// Exact bodies of the new TUNNEL-6 TLS failures. The product fixes the text of
// its own errors; the rule leaves the body free.
const (
	tlsAlertErrBody = "spnego-proxy error: tls_alert_received\n\nThe upstream proxy sent a TLS alert.\n\nSuggested action: Check the upstream proxy's TLS configuration and certificate. Verify that it accepts TLS 1.2 or later from this proxy.\n"
	tlsCertErrBody  = "spnego-proxy error: tls_certificate_error\n\nThe proxy rejected the upstream proxy's TLS certificate.\n\nSuggested action: Verify that the upstream proxy certificate is valid and issued for the configured host. Check -upstream-ca or the system trust store.\n"
	tlsProtoErrBody = "spnego-proxy error: tls_protocol_error\n\nTLS negotiation with the upstream proxy failed.\n\nSuggested action: Verify that the upstream proxy speaks TLS 1.2 or later on this port and that -upstream-tls is configured for it.\n"
)

// expectProxyErrorAllowed accepts any of the named causes, the matching exact
// body, and further parameters on the proxy's own Proxy-Status member. It
// rejects extra framing or proxy metadata headers.
func expectProxyErrorAllowed(m *Message, status int, bodies map[string]string) error {
	if m.StatusCode != status {
		return fmt.Errorf("status: want %d, got %d (Proxy-Status %q)", status, m.StatusCode, m.Joined("Proxy-Status"))
	}
	if len(m.Values("Retry-After")) != 0 {
		return fmt.Errorf("Retry-After: want absent, got %q", m.Joined("Retry-After"))
	}
	if len(m.Values("Via")) != 0 {
		return fmt.Errorf("Via: want absent, got %q", m.Joined("Via"))
	}
	if len(m.Values("Date")) != 0 {
		return fmt.Errorf("Date: want absent, got %q", m.Joined("Date"))
	}
	members := ptProxyStatusMembers(m.Fields)
	if len(members) != 1 {
		return errors.New("Proxy-Status: want only the proxy's own member")
	}
	last, err := ptParseStatusMember(members[len(members)-1])
	if err != nil {
		return fmt.Errorf("Proxy-Status: %w", err)
	}
	if !strings.EqualFold(last.name, "spnego-proxy") {
		return fmt.Errorf("Proxy-Status last member names %q, want spnego-proxy (value %q)", last.name, m.Joined("Proxy-Status"))
	}
	token := last.params["error"]
	body, ok := bodies[token]
	if !ok {
		want := make([]string, 0, len(bodies))
		for k := range bodies {
			want = append(want, k)
		}
		sort.Strings(want)
		return fmt.Errorf("Proxy-Status error: want one of %s, got %q", strings.Join(want, ", "), token)
	}
	if got := m.Joined("Content-Type"); got != "text/plain; charset=utf-8" {
		return fmt.Errorf("Content-Type: want text/plain; charset=utf-8, got %q", got)
	}
	if got := m.Joined("Connection"); got != "close" {
		return fmt.Errorf("Connection: want close, got %q", got)
	}
	if len(m.Values("Transfer-Encoding")) != 0 {
		return fmt.Errorf("Transfer-Encoding: want absent, got %q", m.Joined("Transfer-Encoding"))
	}
	if got, want := m.Joined("Content-Length"), fmt.Sprint(len(body)); got != want {
		return fmt.Errorf("Content-Length: want %s, got %q", want, got)
	}
	if len(m.Body) != len(body) {
		return fmt.Errorf("body length: want %d, got %d (body %q)", len(body), len(m.Body), string(m.Body))
	}
	if string(m.Body) != body {
		return fmt.Errorf("body:\nwant %q\ngot  %q", body, string(m.Body))
	}
	return nil
}

func tlsUpstreamCAFlags(fx *tlsFixtures) []string {
	return []string{"-upstream-tls", "-upstream-ca", fx.caFile}
}

// startTLSAlertServer answers the ClientHello with a fatal handshake_failure
// alert and keeps the TCP connection open long enough for the proxy to read
// the alert before any FIN.
func startTLSAlertServer(_ *tlsFixtures) (*ruleServer, error) {
	return tlsAlert([]byte{2, 40})
}

func tlsAlert(pair []byte) (*ruleServer, error) {
	return startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx != 0 {
			s.AddErr("unexpected upstream connection #%d", idx+1)
			return
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		header := make([]byte, 5)
		if _, err := io.ReadFull(c, header); err != nil {
			s.AddErr("read ClientHello record header: %v", err)
			return
		}
		if header[0] != 0x16 {
			s.AddErr("first TLS record type %d, want handshake (22)", header[0])
			return
		}
		n := int(header[3])<<8 | int(header[4])
		if n <= 0 || n > 1<<16 {
			s.AddErr("ClientHello record length %d", n)
			return
		}
		if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
			s.AddErr("read ClientHello record: %v", err)
			return
		}
		alert := append([]byte{0x15, 0x03, 0x03, 0x00, 0x02}, pair...)
		if _, err := c.Write(alert); err != nil {
			s.AddErr("write alert: %v", err)
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		_, _ = io.Copy(io.Discard, c)
	})
}

// startTLSPostHandshakeAlertServer completes a TLS 1.3 handshake that asks
// for a client certificate. The proxy presents none, so the server sends a
// fatal certificate_required alert after the proxy's handshake returns.
func startTLSPostHandshakeAlertServer(fx *tlsFixtures) (*ruleServer, error) {
	return startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx != 0 {
			s.AddErr("unexpected upstream connection #%d", idx+1)
			return
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		cfg := &tls.Config{
			Certificates: []tls.Certificate{fx.goodCert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			ClientAuth:   tls.RequireAnyClientCert,
		}
		tc := tls.Server(c, cfg)
		// The missing client certificate makes this fail in the expected
		// way, after the server has sent the alert.
		_ = tc.Handshake()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	})
}

// startTLSCertServer offers cert and lets the proxy reject it. It never reads
// an HTTP request because the proxy must stop at certificate verification.
func startTLSCertServer(cert tls.Certificate) func(*tlsFixtures) (*ruleServer, error) {
	return func(*tlsFixtures) (*ruleServer, error) {
		return startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
			if idx != 0 {
				s.AddErr("unexpected upstream connection #%d", idx+1)
				return
			}
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			_ = tc.Handshake()
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			_, _ = io.Copy(io.Discard, c)
		})
	}
}

// startTLSPlaintextServer answers a TLS ClientHello with a plaintext HTTP
// response. The first byte is not a TLS record header.
func startTLSPlaintextServer(_ *tlsFixtures) (*ruleServer, error) {
	return startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx != 0 {
			s.AddErr("unexpected upstream connection #%d", idx+1)
			return
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	})
}

// startTLSEarlyCloseServer accepts the TCP connection and ends it before the
// handshake can complete.
func startTLSEarlyCloseServer(_ *tlsFixtures) (*ruleServer, error) {
	return startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx != 0 {
			s.AddErr("unexpected upstream connection #%d", idx+1)
			return
		}
	})
}

// startTLSBadRecordServer completes the TLS handshake and reads the forwarded
// request, then writes a malformed application-data record directly on the
// TCP connection so the proxy reads an invalid TLS record after its handshake.
func startTLSBadRecordServer(fx *tlsFixtures) (*ruleServer, error) {
	return startRuleServer(func(s *ruleServer, idx int, c net.Conn) {
		if idx != 0 {
			s.AddErr("unexpected upstream connection #%d", idx+1)
			return
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{fx.goodCert}, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			s.AddErr("handshake: %v", err)
			return
		}
		br := bufio.NewReader(tc)
		req, err := ReadRequest(br, true)
		if err != nil {
			s.AddErr("read forwarded request: %v", err)
			return
		}
		switch req.Method {
		case "CONNECT", "GET":
		default:
			s.AddErr("forwarded method %q, want CONNECT or GET", req.Method)
			return
		}
		record := []byte{0x17, 0x03, 0x03, 0x00, 0x05, 0xde, 0xad, 0xbe, 0xef, 0x00}
		if _, err := c.Write(record); err != nil {
			s.AddErr("write invalid TLS record: %v", err)
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	})
}

type tlsFailureVariant struct {
	name  string
	start func(*tlsFixtures) (*ruleServer, error)
	flags func(*tlsFixtures) []string
}

func runTLSFailureVariants(ctx context.Context, cc *CaseContext, connect bool, wantStatus int, bodies map[string]string, variants []tlsFailureVariant) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newTLSFixtures(k)
	if err != nil {
		return err
	}
	req := "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
	if connect {
		req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
	}
	var failures []error
	for _, v := range variants {
		srv, err := v.start(fx)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: start mock upstream: %w", v.name, err))
			continue
		}
		flags := append([]string{"-connect-ports", "443"}, v.flags(fx)...)
		err = func() error {
			p, err := cc.startProxy(ctx, k, srv.Addr(), nil, flags...)
			if err != nil {
				return fmt.Errorf("start proxy: %w", err)
			}
			defer p.Stop()
			m, err := sendRequestAndRead(p.Addr, req)
			if err != nil {
				return fmt.Errorf("read response: %w (proxy stderr: %s)", err, tailLines(string(p.Stderr()), 8))
			}
			if err := expectProxyErrorAllowed(m, wantStatus, bodies); err != nil {
				return err
			}
			return nil
		}()
		srv.Close()
		if err == nil {
			if errs := srv.Errors(); len(errs) > 0 {
				err = fmt.Errorf("mock upstream: %s", strings.Join(errs, "; "))
			}
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", v.name, err))
		}
	}
	return errors.Join(failures...)
}

func runTunnel6TLSAlert(ctx context.Context, cc *CaseContext, connect bool) error {
	return runTLSFailureVariants(ctx, cc, connect, 502,
		map[string]string{"tls_alert_received": tlsAlertErrBody},
		[]tlsFailureVariant{
			{name: "handshake-alert", start: startTLSAlertServer, flags: tlsUpstreamCAFlags},
			{name: "post-handshake-alert", start: startTLSPostHandshakeAlertServer, flags: tlsUpstreamCAFlags},
		})
}

func runTunnel6TLSCertificate(ctx context.Context, cc *CaseContext, connect bool) error {
	return runTLSFailureVariants(ctx, cc, connect, 502,
		map[string]string{"tls_certificate_error": tlsCertErrBody},
		[]tlsFailureVariant{
			{name: "wrong-name", start: startTLSCertServerFromFixture("bad"), flags: tlsUpstreamCAFlags},
			{
				name:  "untrusted-issuer",
				start: startTLSCertServerFromFixture("good"),
				flags: func(fx *tlsFixtures) []string {
					return []string{"-upstream-tls", "-upstream-ca", fx.untrustedCAFile}
				},
			},
		})
}

func startTLSCertServerFromFixture(which string) func(*tlsFixtures) (*ruleServer, error) {
	return func(fx *tlsFixtures) (*ruleServer, error) {
		cert := fx.goodCert
		if which == "bad" {
			cert = fx.badCert
		}
		return startTLSCertServer(cert)(fx)
	}
}

func runTunnel6TLSProtocol(ctx context.Context, cc *CaseContext, connect bool) error {
	return runTLSFailureVariants(ctx, cc, connect, 502,
		map[string]string{"tls_protocol_error": tlsProtoErrBody},
		[]tlsFailureVariant{
			{name: "plaintext-answer", start: startTLSPlaintextServer, flags: tlsUpstreamCAFlags},
			{name: "early-close", start: startTLSEarlyCloseServer, flags: tlsUpstreamCAFlags},
			{name: "invalid-record-after-handshake", start: startTLSBadRecordServer, flags: tlsUpstreamCAFlags},
		})
}

// Both classifications that TUNNEL-6 leaves open are exercised against
// the same upstream, separately from the unambiguous failures.
func runTLSChoices(ctx context.Context, cc *CaseContext) error {
	return errors.Join(
		runTLSFailureVariants(ctx, cc, true, 502, map[string]string{"tls_alert_received": tlsAlertErrBody, "tls_protocol_error": tlsProtoErrBody},
			[]tlsFailureVariant{{name: "close_notify during the handshake", start: func(*tlsFixtures) (*ruleServer, error) { return tlsAlert([]byte{1, 0}) }, flags: tlsUpstreamCAFlags}}),
		runTLSFailureVariants(ctx, cc, true, 502, map[string]string{"tls_certificate_error": tlsCertErrBody, "tls_protocol_error": tlsProtoErrBody},
			[]tlsFailureVariant{{name: "certificate cannot be decoded", start: func(fx *tlsFixtures) (*ruleServer, error) {
				cert := fx.goodCert
				cert.Certificate = [][]byte{{0x30, 0}}
				return startTLSCertServer(cert)(fx)
			}, flags: tlsUpstreamCAFlags}}))
}

func init() {
	registerCoded(CodedCase{ID: "rule-tunnel-6-tls-choices", Catalogue: "FEAT-TLS-2", Parallel: true, Catches: "confuses an early close_notify or an undecodable certificate with a refused TCP connection", Run: runTLSChoices})
	registerCoded(CodedCase{
		ID: "rule-tunnel-6-tls-alert-connect", Catalogue: "FEAT-RULE-24", Parallel: true,
		Catches: "maps a TLS alert from the upstream proxy to connection_refused or tls_protocol_error, or returns the wrong body/headers, for CONNECT",
		Run:     func(ctx context.Context, cc *CaseContext) error { return runTunnel6TLSAlert(ctx, cc, true) },
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-6-tls-alert-http", Catalogue: "FEAT-RULE-25", Parallel: true,
		Catches: "maps a TLS alert from the upstream proxy to connection_refused or tls_protocol_error, or returns the wrong body/headers, for HTTP",
		Run:     func(ctx context.Context, cc *CaseContext) error { return runTunnel6TLSAlert(ctx, cc, false) },
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-6-tls-cert-connect", Catalogue: "FEAT-RULE-26", Parallel: true,
		Catches: "maps a rejected upstream certificate to connection_refused or tls_protocol_error, or returns the wrong body/headers, for CONNECT",
		Run:     func(ctx context.Context, cc *CaseContext) error { return runTunnel6TLSCertificate(ctx, cc, true) },
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-6-tls-cert-http", Catalogue: "FEAT-RULE-27", Parallel: true,
		Catches: "maps a rejected upstream certificate to connection_refused or tls_protocol_error, or returns the wrong body/headers, for HTTP",
		Run:     func(ctx context.Context, cc *CaseContext) error { return runTunnel6TLSCertificate(ctx, cc, false) },
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-6-tls-protocol-connect", Catalogue: "FEAT-RULE-28", Parallel: true,
		Catches: "maps a failed TLS handshake or invalid TLS record to connection_refused or another type, or returns the wrong body/headers, for CONNECT",
		Run:     func(ctx context.Context, cc *CaseContext) error { return runTunnel6TLSProtocol(ctx, cc, true) },
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-6-tls-protocol-http", Catalogue: "FEAT-RULE-29", Parallel: true,
		Catches: "maps a failed TLS handshake or invalid TLS record to connection_refused or another type, or returns the wrong body/headers, for HTTP",
		Run:     func(ctx context.Context, cc *CaseContext) error { return runTunnel6TLSProtocol(ctx, cc, false) },
	})
}
