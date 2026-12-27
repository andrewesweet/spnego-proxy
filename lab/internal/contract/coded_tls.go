package contract

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

type tlsFixtures struct {
	caFile          string
	untrustedCAFile string
	goodCert        tls.Certificate
	badCert         tls.Certificate
}

var (
	tlsFallbackMu   sync.Mutex
	tlsFallbackDirs []string
)

func cleanupTLSFallbackDirs() {
	tlsFallbackMu.Lock()
	dirs := append([]string(nil), tlsFallbackDirs...)
	tlsFallbackDirs = nil
	tlsFallbackMu.Unlock()
	for _, d := range dirs {
		_ = os.RemoveAll(d)
	}
}

func newTLSFixtures(k ...*env.KDC) (*tlsFixtures, error) {
	parent := ""
	var owner *env.KDC
	if len(k) > 0 {
		owner = k[0]
	}
	if owner != nil && owner.Dir != "" {
		parent = owner.Dir
	}
	dir, err := os.MkdirTemp(parent, "tls-")
	if err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	if parent == "" {
		tlsFallbackMu.Lock()
		tlsFallbackDirs = append(tlsFallbackDirs, dir)
		tlsFallbackMu.Unlock()
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "lab test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), caPEM, 0o600); err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	makeLeaf := func(serial int64, dns []string, ips []net.IP) (tls.Certificate, error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "lab upstream"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     dns,
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &key.PublicKey, caKey)
		if err != nil {
			return tls.Certificate{}, err
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return tls.Certificate{}, err
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		return tls.X509KeyPair(certPEM, keyPEM)
	}
	good, err := makeLeaf(2, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	bad, err := makeLeaf(3, []string{"wrong.example"}, nil)
	if err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	untrustedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	untrustedTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(4),
		Subject:               pkix.Name{CommonName: "lab untrusted test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	untrustedDER, err := x509.CreateCertificate(rand.Reader, untrustedTmpl, untrustedTmpl, &untrustedKey.PublicKey, untrustedKey)
	if err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	untrustedCAFile := filepath.Join(dir, "untrusted-ca.pem")
	untrustedPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: untrustedDER})
	if err := os.WriteFile(untrustedCAFile, untrustedPEM, 0o600); err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	return &tlsFixtures{
		caFile:          filepath.Join(dir, "ca.pem"),
		untrustedCAFile: untrustedCAFile,
		goodCert:        good,
		badCert:         bad,
	}, nil
}

type tlsUpstream struct {
	Addr     string
	ln       net.Listener
	wg       sync.WaitGroup
	mu       sync.Mutex
	requests int
	closed   chan struct{}
	once     sync.Once
}

func startTLSUpstream(cert tls.Certificate) (*tlsUpstream, error) {
	return startTLSUpstreamConfig(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
}

func startTLSUpstreamConfig(cfg *tls.Config) (*tlsUpstream, error) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ln := tls.NewListener(raw, cfg)
	u := &tlsUpstream{Addr: raw.Addr().String(), ln: ln, closed: make(chan struct{})}
	u.wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u.wg.Go(func() {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					_ = c.SetReadDeadline(time.Now().Add(8 * time.Second))
					_, err := ReadRequest(br, false)
					if err != nil {
						return
					}
					u.mu.Lock()
					u.requests++
					u.mu.Unlock()
					_ = c.SetWriteDeadline(time.Now().Add(8 * time.Second))
					if _, err := c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")); err != nil {
						return
					}
				}
			})
		}
	})
	return u, nil
}

func (u *tlsUpstream) Requests() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.requests
}

func (u *tlsUpstream) Close() {
	u.once.Do(func() {
		close(u.closed)
		_ = u.ln.Close()
	})
	done := make(chan struct{})
	go func() { u.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

func runTLSUpstreamModes(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newTLSFixtures(k)
	if err != nil {
		return err
	}
	up, err := startTLSUpstream(fx.goodCert)
	if err != nil {
		return err
	}
	defer up.Close()

	// Custom CA verifies and succeeds.
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-upstream-tls", "-upstream-ca", fx.caFile)
	if err != nil {
		return err
	}
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		_ = p.Stop()
		return err
	}
	if m.StatusCode != 200 || string(m.Body) != "OK" {
		_ = p.Stop()
		return fmt.Errorf("TLS custom CA request: status %d body %q, want 200 OK", m.StatusCode, string(m.Body))
	}
	if up.Requests() < 1 {
		_ = p.Stop()
		return errors.New("TLS upstream received no request")
	}
	_ = p.Stop()

	// Insecure mode skips verification and logs a warning.
	p, err = cc.startProxy(ctx, k, up.Addr, nil, "-upstream-tls", "-upstream-tls-insecure")
	if err != nil {
		return err
	}
	m, err = sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		_ = p.Stop()
		return err
	}
	if m.StatusCode != 200 {
		_ = p.Stop()
		return fmt.Errorf("TLS insecure request: status %d body %q, want 200", m.StatusCode, string(m.Body))
	}
	logs := string(p.Stderr())
	if !strings.Contains(logs, "upstream TLS certificate verification is disabled") {
		_ = p.Stop()
		return fmt.Errorf("insecure TLS startup warning missing:\n%s", tailLines(logs, 10))
	}
	_ = p.Stop()
	return nil
}

func runTLSBadName(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newTLSFixtures(k)
	if err != nil {
		return err
	}
	up, err := startTLSUpstream(fx.badCert)
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-upstream-tls", "-upstream-ca", fx.caFile)
	if err != nil {
		return err
	}
	defer p.Stop()
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if err := expectProxyErrorAllowed(m, false, 502, map[string]string{"tls_certificate_error": tlsCertErrBody}); err != nil {
		return fmt.Errorf("bad certificate name: %w", err)
	}
	if up.Requests() != 0 {
		return fmt.Errorf("bad certificate name: upstream received %d request(s), want 0", up.Requests())
	}
	return nil
}

func runTLSInsecureWarning(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	dead, err := freeClosedAddr()
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, dead, nil, "-upstream-tls-insecure")
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := WaitPseudonym(ctx, p); err != nil {
		return err
	}
	// Give the startup warning a moment to reach the log buffer.
	deadline := time.Now().Add(2 * time.Second)
	for {
		logs := string(p.Stderr())
		for _, line := range strings.Split(logs, "\n") {
			if strings.Contains(line, `"level":"WARN"`) && strings.Contains(line, "upstream TLS certificate verification is disabled") {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("missing Warn log for insecure TLS:\n%s", tailLines(logs, 10))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// runTLSBelow12Refused checks the TLS 1.2 minimum: an upstream that only
// speaks TLS 1.1 must fail the handshake without receiving an HTTP request.
func runTLSBelow12Refused(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newTLSFixtures(k)
	if err != nil {
		return err
	}
	const legacySuite = tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
	up, err := startTLSUpstreamConfig(&tls.Config{
		Certificates: []tls.Certificate{fx.goodCert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: []uint16{legacySuite},
	})
	if err != nil {
		return err
	}
	defer up.Close()
	// Prove the upstream really completes a TLS 1.1 handshake with the trusted
	// certificate and right name before expecting the proxy to refuse it.
	caPEM, err := os.ReadFile(fx.caFile)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("failed to parse lab CA")
	}
	probe, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", up.Addr, &tls.Config{
		RootCAs:      pool,
		ServerName:   "127.0.0.1",
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: []uint16{legacySuite},
	})
	if err != nil {
		return fmt.Errorf("probe TLS 1.1 upstream: %w", err)
	}
	if v := probe.ConnectionState().Version; v > tls.VersionTLS11 {
		_ = probe.Close()
		return fmt.Errorf("probe TLS upstream version: want <= TLS 1.1, got %#x", v)
	}
	_ = probe.Close()
	if got := up.Requests(); got != 0 {
		return fmt.Errorf("probe sent %d HTTP request(s), want 0", got)
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-upstream-tls", "-upstream-ca", fx.caFile)
	if err != nil {
		return err
	}
	defer p.Stop()
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if err := expectProxyErrorAllowed(m, false, 502, map[string]string{
		"tls_alert_received": tlsAlertErrBody,
		"tls_protocol_error": tlsProtoErrBody,
	}); err != nil {
		return fmt.Errorf("TLS 1.1 upstream: %w", err)
	}
	if got := up.Requests(); got != 0 {
		return fmt.Errorf("TLS 1.1 upstream received %d HTTP request(s), want 0", got)
	}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "tls-upstream-modes", Catalogue: "FEAT-TLS-1", Catches: "custom CA TLS upstream fails, fails to use TLS, or insecure mode lacks warning", Run: runTLSUpstreamModes})
	registerCoded(CodedCase{ID: "tls-bad-name", Catalogue: "FEAT-TLS-1", Catches: "accepts certificate with mismatched host name", Run: runTLSBadName})
	registerCoded(CodedCase{ID: "tls-below-1-2-refused", Catalogue: "FEAT-TLS-1", Parallel: true, Catches: "accepts a TLS 1.1 upstream handshake or does not refuse it with 502 tls_alert_received/tls_protocol_error and the exact body", Run: runTLSBelow12Refused})
	registerCoded(CodedCase{ID: "tls-bad-name-mapping", Catalogue: "FEAT-TLS-2", Catches: "mismatched certificate host name is not mapped to 502 tls_certificate_error with the exact body", Run: runTLSBadName})
	registerCoded(CodedCase{ID: "tls-insecure-warning", Catalogue: "FEAT-CLI-20", Catches: "-upstream-tls-insecure does not log startup warning", Run: runTLSInsecureWarning})
}

type tlsTunnelUpstream struct {
	Addr string
	ln   net.Listener
	wg   sync.WaitGroup
	mu   sync.Mutex
	errs []string
	once sync.Once
}

// recordConn captures every byte read by the TLS server from the client so the
// test can inspect the raw TLS record envelope. In TLS 1.2 the outer record
// type still tells an alert (21) from application data (23); TLS 1.3 encrypts
// alerts inside application-data records.
type recordConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func (c *recordConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.buf = append(c.buf, p[:n]...)
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordConn) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]byte, len(c.buf))
	copy(out, c.buf)
	return out
}

func parseTLSRecordTypes(data []byte) ([]byte, error) {
	var types []byte
	for len(data) > 0 {
		if len(data) < 5 {
			return nil, fmt.Errorf("truncated TLS record header: %d trailing byte(s)", len(data))
		}
		typ := data[0]
		// RFC 8449 allows up to 16 KiB of plaintext plus expansion.
		if n := int(binary.BigEndian.Uint16(data[3:5])); n > 18432 {
			return nil, fmt.Errorf("TLS record type %d has implausible length %d", typ, n)
		} else if len(data) < 5+n {
			return nil, fmt.Errorf("truncated TLS record type %d: have %d payload bytes, want %d", typ, len(data)-5, n)
		} else {
			types = append(types, typ)
			data = data[5+n:]
		}
	}
	return types, nil
}

// checkCloseNotifyRecords requires the TLS peer's last record before stream
// end to be an alert (21), after at least one application-data record (23).
// A bare TCP FIN at a record boundary is accepted by crypto/tls' Read as EOF,
// so checking only ReadAll would miss a proxy that omits close_notify.
func checkCloseNotifyRecords(raw []byte) error {
	types, err := parseTLSRecordTypes(raw)
	if err != nil {
		return err
	}
	if len(types) == 0 {
		return errors.New("no TLS records recorded from client")
	}
	sawApp := false
	for _, typ := range types {
		if typ == 23 {
			sawApp = true
		}
	}
	if !sawApp {
		return fmt.Errorf("no application-data TLS record before closure (record types %v)", types)
	}
	if last := types[len(types)-1]; last != 21 {
		return fmt.Errorf("last TLS record type is %d, want alert (21) close_notify before end of stream (record types %v)", last, types)
	}
	return nil
}

func startTLSTunnelUpstream(cert tls.Certificate, slowPayload string, chunks int, maxVersion uint16, requireAlert bool) (*tlsTunnelUpstream, error) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if maxVersion != 0 {
		cfg.MaxVersion = maxVersion
	}
	u := &tlsTunnelUpstream{Addr: raw.Addr().String(), ln: raw}
	u.wg.Go(func() {
		for {
			rawConn, err := raw.Accept()
			if err != nil {
				return
			}
			u.wg.Go(func() {
				rc := &recordConn{Conn: rawConn}
				c := tls.Server(rc, cfg)
				defer rawConn.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(c)
				req, err := ReadRequest(br, true)
				if err != nil || req.Method != "CONNECT" {
					u.mu.Lock()
					u.errs = append(u.errs, fmt.Sprintf("accept: %v", err))
					u.mu.Unlock()
					return
				}
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				for i := 0; i < chunks; i++ {
					if _, err := io.WriteString(c, slowPayload); err != nil {
						u.mu.Lock()
						u.errs = append(u.errs, fmt.Sprintf("write chunk %d: %v", i, err))
						u.mu.Unlock()
						return
					}
					time.Sleep(60 * time.Millisecond)
				}
				data, err := io.ReadAll(br)
				if requireAlert {
					if rerr := checkCloseNotifyRecords(rc.Bytes()); rerr != nil {
						u.mu.Lock()
						u.errs = append(u.errs, fmt.Sprintf("half-close TLS records: %v", rerr))
						u.mu.Unlock()
					}
				}
				if err != nil || string(data) != "TLS-CLIENT-DATA" {
					u.mu.Lock()
					u.errs = append(u.errs, fmt.Sprintf("read client data: err=%v got=%q", err, string(data)))
					u.mu.Unlock()
					return
				}
				_, _ = io.WriteString(c, "TLS-REVERSE-REPLY")
				_ = c.CloseWrite()
			})
		}
	})
	return u, nil
}

func (u *tlsTunnelUpstream) Err() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.errs) > 0 {
		return errors.New(strings.Join(u.errs, "; "))
	}
	return nil
}

func (u *tlsTunnelUpstream) Close() {
	u.once.Do(func() { _ = u.ln.Close() })
	done := make(chan struct{})
	go func() { u.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

func runTLSTunnelHalfCloseVariant(ctx context.Context, cc *CaseContext, k *env.KDC, fx *tlsFixtures, label string, maxVersion uint16, requireAlert bool) error {
	const slowPayload = "TLS-PACED-CHUNK"
	const chunks = 8
	up, err := startTLSTunnelUpstream(fx.goodCert, slowPayload, chunks, maxVersion, requireAlert)
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-upstream-tls", "-upstream-ca", fx.caFile,
		"-connect-ports", "443", "-idle-timeout", "300ms")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, true)
	if err != nil {
		return fmt.Errorf("%s CONNECT response: %w", label, err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s CONNECT status: want 200, got %d", label, resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "TLS-CLIENT-DATA"); err != nil {
		return err
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(br)
	if err != nil {
		return fmt.Errorf("%s read TLS tunnel payload: %w (got %q)", label, err, string(got))
	}
	want := strings.Repeat(slowPayload, chunks) + "TLS-REVERSE-REPLY"
	if string(got) != want {
		return fmt.Errorf("%s TLS tunnel payload: want %q, got %q", label, want, string(got))
	}
	if err := up.Err(); err != nil {
		return fmt.Errorf("%s TLS upstream: %w", label, err)
	}
	return nil
}

func runTLSTunnelHalfClose(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newTLSFixtures(k)
	if err != nil {
		return err
	}
	// TLS 1.2 keeps alert records visible in the outer record type, so the
	// upstream can require a close_notify alert as the last record.
	if err := runTLSTunnelHalfCloseVariant(ctx, cc, k, fx, "TLS 1.2", tls.VersionTLS12, true); err != nil {
		return err
	}
	// Keep the payload check with TLS 1.3 negotiation, where alerts are
	// encrypted inside application-data records.
	return runTLSTunnelHalfCloseVariant(ctx, cc, k, fx, "TLS 1.3 payload", 0, false)
}

func listenSmallRCVBuf() (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
}

type stalledTLSUpstream struct {
	Addr    string
	ln      net.Listener
	wg      sync.WaitGroup
	mu      sync.Mutex
	conns   []net.Conn
	errs    []string
	closed  chan struct{}
	once    sync.Once
	ended   chan struct{}
	endOnce sync.Once
}

func (u *stalledTLSUpstream) markEnded() {
	u.endOnce.Do(func() { close(u.ended) })
}

func (u *stalledTLSUpstream) Ended() <-chan struct{} { return u.ended }

func (u *stalledTLSUpstream) Err() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.errs) > 0 {
		return errors.New(strings.Join(u.errs, "; "))
	}
	return nil
}

func startStalledTLSUpstream(cert tls.Certificate) (*stalledTLSUpstream, error) {
	ln, err := listenSmallRCVBuf()
	if err != nil {
		return nil, err
	}
	u := &stalledTLSUpstream{Addr: ln.Addr().String(), ln: ln, closed: make(chan struct{}), ended: make(chan struct{})}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	u.wg.Go(func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := rawConn.(*net.TCPConn); ok {
				_ = tc.SetReadBuffer(4096)
			}
			u.mu.Lock()
			u.conns = append(u.conns, rawConn)
			u.mu.Unlock()
			u.wg.Go(func() {
				defer rawConn.Close()
				c := tls.Server(rawConn, cfg)
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(c)
				req, err := ReadRequest(br, true)
				if err != nil || req.Method != "CONNECT" {
					u.mu.Lock()
					u.errs = append(u.errs, fmt.Sprintf("accept: err=%v", err))
					u.mu.Unlock()
					return
				}
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					u.mu.Lock()
					u.errs = append(u.errs, fmt.Sprintf("write CONNECT 200: %v", err))
					u.mu.Unlock()
					return
				}
				// Stop reading the client side entirely. Keep a slow reverse
				// trickle flowing so an implementation that lets reverse traffic
				// refresh the tunnel lifetime stays open and is caught.
				_ = c.SetDeadline(time.Time{})
				for {
					select {
					case <-u.closed:
						return
					default:
					}
					_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
					_, werr := c.Write([]byte("a"))
					if werr != nil {
						var ne net.Error
						if !errors.As(werr, &ne) || !ne.Timeout() {
							u.markEnded()
							return
						}
						select {
						case <-u.closed:
							return
						case <-time.After(50 * time.Millisecond):
						}
						continue
					}
					select {
					case <-u.closed:
						return
					case <-time.After(100 * time.Millisecond):
					}
				}
			})
		}
	})
	return u, nil
}

func (u *stalledTLSUpstream) Close() {
	u.once.Do(func() {
		close(u.closed)
		_ = u.ln.Close()
		u.mu.Lock()
		for _, c := range u.conns {
			_ = c.Close()
		}
		u.mu.Unlock()
	})
	done := make(chan struct{})
	go func() { u.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

func runTLSTunnelStalledReader(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newTLSFixtures(k)
	if err != nil {
		return err
	}
	up, err := startStalledTLSUpstream(fx.goodCert)
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-upstream-tls", "-upstream-ca", fx.caFile,
		"-connect-ports", "443", "-idle-timeout", "1s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, true)
	if err != nil {
		return fmt.Errorf("CONNECT response: %w", err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	// Give the client its own deadline beyond the test's 10 s bound so a
	// proxy that never closes fails the bound instead of a client timeout.
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	// Keep the client sending enough to saturate the small upstream receive
	// buffer and block the proxy's write, while reading the slow reverse
	// trickle so it does not itself stall.
	var sentBytes, reverseBytes atomic.Int64
	writeDone := make(chan error, 1)
	go func() {
		chunk := []byte(strings.Repeat("x", 32*1024))
		for {
			n, err := conn.Write(chunk)
			if n > 0 {
				sentBytes.Add(int64(n))
			}
			if err != nil {
				writeDone <- err
				return
			}
		}
	}()
	type readResult struct {
		n   int64
		err error
	}
	readDone := make(chan readResult, 1)
	go func() {
		buf := make([]byte, 4096)
		var total int64
		for {
			n, err := br.Read(buf)
			total += int64(n)
			if n > 0 {
				reverseBytes.Add(int64(n))
			}
			if err != nil {
				readDone <- readResult{n: total, err: err}
				return
			}
		}
	}()
	var (
		gotRead, gotWrite, gotUp bool
		readRes                  readResult
	)
	endedCh := up.Ended()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for !(gotRead && gotWrite && gotUp) {
		select {
		case readRes = <-readDone:
			gotRead = true
			readDone = nil
		case <-writeDone:
			gotWrite = true
			writeDone = nil
		case <-endedCh:
			gotUp = true
			endedCh = nil
		case <-timer.C:
			return fmt.Errorf("stalled TLS reader kept tunnel alive past 10s with -idle-timeout 1s (client read done=%v, client write done=%v, upstream connection closed=%v, client sent=%d bytes, reverse bytes=%d)",
				gotRead, gotWrite, gotUp, sentBytes.Load(), reverseBytes.Load())
		}
	}
	if readRes.n < 2 {
		return fmt.Errorf("reverse traffic delivered %d byte(s), want at least 2 before close", readRes.n)
	}
	if err := up.Err(); err != nil {
		return fmt.Errorf("stalled TLS upstream: %w", err)
	}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "tls-tunnel-half-close", Catalogue: "FEAT-TLS-3.wire", Parallel: true, Catches: "TLS upstream tunnel loses paced records, fails half-close/close_notify, or drops reverse reply", Run: runTLSTunnelHalfClose})
	registerCoded(CodedCase{ID: "tls-tunnel-half-close-feature", Catalogue: "FEAT-TUNNEL-2.wire", Parallel: true, Catches: "TLS upstream tunnel loses paced records, fails half-close/close_notify, or drops reverse reply", Run: runTLSTunnelHalfClose})
	registerCoded(CodedCase{ID: "tls-tunnel-stalled-reader", Catalogue: "FEAT-TLS-3.wire", Parallel: true, Catches: "stalled TLS upstream reader is kept alive by reverse traffic and does not close both connections within budget", Run: runTLSTunnelStalledReader})
	registerCoded(CodedCase{ID: "tls-tunnel-stalled-reader-feature", Catalogue: "FEAT-TUNNEL-2.wire", Parallel: true, Catches: "stalled TLS upstream reader is kept alive by reverse traffic and does not close both connections within budget", Run: runTLSTunnelStalledReader})
}
