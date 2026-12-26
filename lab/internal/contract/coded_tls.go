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
	"time"
)

type tlsFixtures struct {
	caFile   string
	goodCert tls.Certificate
	badCert  tls.Certificate
}

func newTLSFixtures() (*tlsFixtures, error) {
	dir, err := os.MkdirTemp("", "lab-tls-")
	if err != nil {
		return nil, err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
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
		return nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), caPEM, 0o600); err != nil {
		return nil, err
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
		return nil, err
	}
	bad, err := makeLeaf(3, []string{"wrong.example"}, nil)
	if err != nil {
		return nil, err
	}
	return &tlsFixtures{caFile: filepath.Join(dir, "ca.pem"), goodCert: good, badCert: bad}, nil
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
	fx, err := newTLSFixtures()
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
	fx, err := newTLSFixtures()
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
	if err := expectProxyError(m, 502, "connection_refused", refusedErrBody); err != nil {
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
	fx, err := newTLSFixtures()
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
	if err := expectProxyError(m, 502, "connection_refused", refusedErrBody); err != nil {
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
	registerCoded(CodedCase{ID: "tls-below-1-2-refused", Catalogue: "FEAT-TLS-1", Parallel: true, Catches: "accepts a TLS 1.1 upstream handshake and sends an HTTP request instead of failing with 502 connection_refused", Run: runTLSBelow12Refused})
	registerCoded(CodedCase{ID: "tls-bad-name-mapping", Catalogue: "FEAT-TLS-2", Catches: "mismatched certificate host name is not mapped to 502 connection_refused", Run: runTLSBadName})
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

func startTLSTunnelUpstream(cert tls.Certificate, slowPayload string, chunks int) (*tlsTunnelUpstream, error) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	ln := tls.NewListener(raw, cfg)
	u := &tlsTunnelUpstream{Addr: raw.Addr().String(), ln: ln}
	u.wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u.wg.Go(func() {
				defer c.Close()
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
				if err != nil || string(data) != "TLS-CLIENT-DATA" {
					u.mu.Lock()
					u.errs = append(u.errs, fmt.Sprintf("read client data: err=%v got=%q", err, string(data)))
					u.mu.Unlock()
					return
				}
				_, _ = io.WriteString(c, "TLS-REVERSE-REPLY")
				if cw, ok := c.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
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

func runTLSTunnelHalfClose(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newTLSFixtures()
	if err != nil {
		return err
	}
	const slowPayload = "TLS-PACED-CHUNK"
	const chunks = 8
	up, err := startTLSTunnelUpstream(fx.goodCert, slowPayload, chunks)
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
		return fmt.Errorf("CONNECT response: %w", err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "TLS-CLIENT-DATA"); err != nil {
		return err
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(br)
	if err != nil {
		return fmt.Errorf("read TLS tunnel payload: %w (got %q)", err, string(got))
	}
	want := strings.Repeat(slowPayload, chunks) + "TLS-REVERSE-REPLY"
	if string(got) != want {
		return fmt.Errorf("TLS tunnel payload: want %q, got %q", want, string(got))
	}
	if err := up.Err(); err != nil {
		return fmt.Errorf("TLS upstream: %w", err)
	}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "tls-tunnel-half-close", Catalogue: "FEAT-TLS-3.wire", Catches: "TLS upstream tunnel loses paced records, fails half-close/close_notify, or drops reverse reply", Run: runTLSTunnelHalfClose})
}
