package contract

import (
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
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// TLS behaviour inherited from the standard library: FEAT-RULE-50 to 52, 58 and 59.
// The cases use a local TLS upstream, a real KDC and the normal proxy process.

var libraryIP = net.IPv4(127, 0, 0, 1).String()

type libraryCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

type libraryLeafSpec struct {
	cn        string
	dns       []string
	ips       []net.IP
	notBefore time.Time
	notAfter  time.Time
	eku       []x509.ExtKeyUsage
}

type libraryTLSFixtures struct {
	dir        string
	root       *libraryCA
	other      *libraryCA
	rootFile   string
	otherFile  string
	bundleFile string
}

var libraryLeafSerial atomic.Int64

func newLibraryCA(cn string, serial int64, parent *libraryCA) (*libraryCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &libraryCA{
		cert: cert,
		key:  key,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}, nil
}

func makeLibraryLeaf(issuer *libraryCA, spec libraryLeafSpec, chain ...*libraryCA) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	notBefore, notAfter := spec.notBefore, spec.notAfter
	if notBefore.IsZero() {
		notBefore = now.Add(-time.Hour)
	}
	if notAfter.IsZero() {
		notAfter = now.Add(24 * time.Hour)
	}
	eku := spec.eku
	if eku == nil {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(libraryLeafSerial.Add(1001)),
		Subject:      pkix.Name{CommonName: spec.cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
		DNSNames:     spec.dns,
		IPAddresses:  spec.ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.cert, &key.PublicKey, issuer.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert := tls.Certificate{PrivateKey: key, Certificate: [][]byte{der}}
	for _, c := range chain {
		cert.Certificate = append(cert.Certificate, c.cert.Raw)
	}
	return cert, nil
}

func newLibraryTLS(k *env.KDC) (*libraryTLSFixtures, error) {
	parent := ""
	if k != nil {
		parent = k.Dir
	}
	dir, err := os.MkdirTemp(parent, "library-tls-")
	if err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	root, err := newLibraryCA("lab library root", 1, nil)
	if err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	other, err := newLibraryCA("lab library other root", 2, nil)
	if err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	f := &libraryTLSFixtures{
		dir:        dir,
		root:       root,
		other:      other,
		rootFile:   filepath.Join(dir, "root.pem"),
		otherFile:  filepath.Join(dir, "other.pem"),
		bundleFile: filepath.Join(dir, "bundle.pem"),
	}
	if err := os.WriteFile(f.rootFile, root.pem, 0o600); err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	if err := os.WriteFile(f.otherFile, other.pem, 0o600); err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	bundle := append(append([]byte{}, root.pem...), other.pem...)
	if err := os.WriteFile(f.bundleFile, bundle, 0o600); err != nil {
		return nil, notMeasured("make the TLS fixtures: %w", err)
	}
	return f, nil
}

func libraryLoopbackSpec(cn string) libraryLeafSpec {
	return libraryLeafSpec{cn: cn, ips: []net.IP{net.ParseIP(libraryIP)}}
}

func libraryRootFlags(fx *libraryTLSFixtures) []string {
	return []string{"-upstream-tls", "-upstream-ca", fx.rootFile}
}

func runLibraryTLSRequest(ctx context.Context, cc *CaseContext, k *env.KDC, cert tls.Certificate, host string, extraEnv map[string]string, flags []string, wantOK bool, wantSNI ...string) error {
	rec := &librarySNIRecorder{}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			rec.add(hello.ServerName)
			return nil, nil
		},
	}
	up, err := startTLSUpstreamConfig(cfg)
	if err != nil {
		return notMeasured("start the TLS upstream: %w", err)
	}
	defer up.Close()
	_, port, err := net.SplitHostPort(up.Addr)
	if err != nil {
		return notMeasured("TLS upstream address %q: %w", up.Addr, err)
	}
	if host == "" {
		host = libraryIP
	}
	upstream := net.JoinHostPort(host, port)
	p, err := cc.startProxy(ctx, k, upstream, extraEnv, flags...)
	if err != nil {
		return fmt.Errorf("start proxy for %s: %w", upstream, err)
	}
	defer p.Stop()
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return fmt.Errorf("read response for %s: %w (proxy stderr: %s)", upstream, err, tailLines(string(p.Stderr()), 8))
	}
	if len(rec.list()) == 0 {
		return errors.New("no ClientHello at the TLS fixture")
	}
	if len(wantSNI) > 0 {
		if err := checkLibrarySNI(rec.list(), wantSNI[0]); err != nil {
			return err
		}
	}
	if wantOK {
		if m.StatusCode != 200 || string(m.Body) != "OK" {
			return fmt.Errorf("TLS request to %s: status %d body %q, want 200 OK", upstream, m.StatusCode, string(m.Body))
		}
		if up.Requests() < 1 {
			return fmt.Errorf("TLS request to %s: upstream received no request", upstream)
		}
		return nil
	}
	if m.StatusCode != 502 {
		return fmt.Errorf("TLS rejection: status %d, want 502", m.StatusCode)
	}
	if err := checkOwnError(m.Fields, "tls_certificate_error"); err != nil {
		return fmt.Errorf("TLS request to %s: %w", upstream, err)
	}
	if got := up.Requests(); got != 0 {
		return fmt.Errorf("TLS request to %s: rejected handshake still sent %d request(s)", upstream, got)
	}
	return nil
}

type librarySNIRecorder struct {
	mu    sync.Mutex
	names []string
}

func (r *librarySNIRecorder) add(name string) {
	r.mu.Lock()
	r.names = append(r.names, name)
	r.mu.Unlock()
}

func (r *librarySNIRecorder) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.names...)
}

func checkLibrarySNI(names []string, want string) error {
	if len(names) == 0 {
		return errors.New("upstream observed no ClientHello")
	}
	for _, name := range names {
		if name != want {
			if want == "" {
				return fmt.Errorf("ClientHello sent SNI %q, want no SNI", name)
			}
			return fmt.Errorf("ClientHello sent SNI %q, want %q", name, want)
		}
	}
	return nil
}

// runLibraryTLS gives every case new roots. The positive and negative
// observations in the replacement case use the same leaf and trust store.
func runLibraryTLS(ctx context.Context, cc *CaseContext, kind string) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newLibraryTLS(k)
	if err != nil {
		return err
	}
	host := libraryIP
	spec := libraryLoopbackSpec("lab server")
	issuer := fx.root
	var chain []*libraryCA
	var sni []string
	flags := libraryRootFlags(fx)
	ok := true
	switch kind {
	case "trusted-intermediate", "issuing-anchor":
		issuer, err = newLibraryCA("lab intermediate", 10, fx.root)
		if err != nil {
			return notMeasured("make intermediate: %w", err)
		}
		// With the issuer as anchor, only the client gets the intermediate.
		if kind == "trusted-intermediate" {
			chain = []*libraryCA{issuer}
		} else if err := os.WriteFile(fx.rootFile, issuer.pem, 0o600); err != nil {
			return notMeasured("write issuing anchor: %w", err)
		}
	case "client-only":
		spec.eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		ok = false
	case "expired":
		spec.notBefore = time.Now().Add(-48 * time.Hour)
		spec.notAfter = time.Now().Add(-time.Hour)
		ok = false
	case "not-yet-valid":
		spec.notBefore = time.Now().Add(time.Hour)
		spec.notAfter = time.Now().Add(48 * time.Hour)
		ok = false
	case "wildcard-one-label", "wildcard-two-labels", "partial-wildcard":
		host = "one.tls.test"
		spec = libraryLeafSpec{dns: []string{"*.tls.test"}}
		if kind == "wildcard-two-labels" {
			host = "a.b.tls.test"
			ok = false
		}
		if kind == "partial-wildcard" {
			host = "foo.tls.test"
			spec = libraryLeafSpec{dns: []string{"f*.tls.test"}}
			ok = false
		}
		cc, err = libraryHosts(ctx, cc, host)
		if err != nil {
			return err
		}
	case "cn-without-san":
		host = "localhost"
		spec = libraryLeafSpec{cn: host}
		ok = false
	case "sni-dns-verified", "sni-dns-insecure":
		host = "localhost"
		spec = libraryLeafSpec{dns: []string{host}}
		sni = []string{host}
		if kind == "sni-dns-insecure" {
			flags = []string{"-upstream-tls", "-upstream-tls-insecure"}
		}
	case "sni-ip-none":
		sni = []string{""}
	case "ip-literal", "custom-bundle-replaces-roots", "multi-ca-bundle":
		// Use a leaf for the loopback address.
	default:
		return fmt.Errorf("unknown TLS case %q", kind)
	}
	cert, err := makeLibraryLeaf(issuer, spec, chain...)
	if err != nil {
		return notMeasured("make TLS leaf: %w", err)
	}
	switch kind {
	case "multi-ca-bundle":
		flags = []string{"-upstream-tls", "-upstream-ca", fx.bundleFile}
		second, err := makeLibraryLeaf(fx.other, spec)
		if err != nil {
			return notMeasured("make second leaf: %w", err)
		}
		for i, leaf := range []tls.Certificate{cert, second} {
			if err := runLibraryTLSRequest(ctx, cc, k, leaf, host, nil, flags, true); err != nil {
				return fmt.Errorf("CA %d: %w", i+1, err)
			}
		}
		return nil
	case "custom-bundle-replaces-roots":
		empty, err := os.MkdirTemp(fx.dir, "ssl-cert-dir-")
		if err != nil {
			return notMeasured("make empty trust directory: %w", err)
		}
		roots := map[string]string{"SSL_CERT_FILE": fx.rootFile, "SSL_CERT_DIR": empty}
		if err := runLibraryTLSRequest(ctx, cc, k, cert, host, roots, []string{"-upstream-tls"}, true); err != nil {
			return notMeasured("cannot establish default trust: %w", err)
		}
		return runLibraryTLSRequest(ctx, cc, k, cert, host, roots, []string{"-upstream-tls", "-upstream-ca", fx.otherFile}, false)
	}
	return runLibraryTLSRequest(ctx, cc, k, cert, host, nil, flags, ok, sni...)
}

func init() {
	for _, c := range []struct{ id, rule, why string }{
		{"trusted-intermediate", "58", "rejects a server chain that includes a trusted intermediate CA"},
		{"issuing-anchor", "59", "rejects a server leaf whose issuing intermediate is the only trust anchor"},
		{"client-only", "50", "accepts a server certificate valid only for client authentication"},
		{"expired", "50", "accepts an expired server certificate from a trusted chain"},
		{"not-yet-valid", "50", "accepts a not-yet-valid server certificate from a trusted chain"},
		{"wildcard-one-label", "58", "rejects a DNS wildcard that matches one label"},
		{"wildcard-two-labels", "50", "accepts a DNS wildcard for a name with two labels"},
		{"partial-wildcard", "50", "accepts a partial-label DNS wildcard for a matching name"},
		{"ip-literal", "58", "rejects a trusted certificate with a matching IP address SAN"},
		{"cn-without-san", "50", "accepts a matching common name without a subject alternative name"},
		{"multi-ca-bundle", "59", "trusts only one CA from a bundle with two CAs"},
		{"custom-bundle-replaces-roots", "51", "adds a custom CA bundle to the default roots instead of replacing them"},
		{"sni-dns-verified", "52", "omits the DNS host from SNI when verifying the certificate"},
		{"sni-dns-insecure", "52", "omits the DNS host from SNI when certificate verification is disabled"},
		{"sni-ip-none", "52", "sends an SNI name for an IP literal upstream"},
	} {
		registerCoded(CodedCase{ID: "library-tls-" + c.id, Catalogue: "FEAT-RULE-" + c.rule, Parallel: true, Catches: c.why, Run: func(ctx context.Context, cc *CaseContext) error { return runLibraryTLS(ctx, cc, c.id) }})
	}
}
