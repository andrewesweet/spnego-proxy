package contract

import (
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func verifyLibraryLeaf(leaf tlsLeaf, roots *x509.CertPool, intermediates *x509.CertPool, dnsName string) error {
	_, err := leaf.cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       dnsName,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

type tlsLeaf struct {
	cert *x509.Certificate
}

func parseLibraryLeaf(t *testing.T, der []byte) tlsLeaf {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tlsLeaf{cert: cert}
}

func TestLibraryTLSLeafVerification(t *testing.T) {
	now := time.Now()
	root, err := newLibraryCA("test root", 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	inter, err := newLibraryCA("test intermediate", 2, root)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(inter.cert)

	trusted, err := makeLibraryLeaf(inter, libraryLoopbackSpec("trusted"), inter)
	if err != nil {
		t.Fatal(err)
	}
	if len(trusted.Certificate) != 2 {
		t.Fatalf("trusted chain has %d certificate(s), want leaf and intermediate", len(trusted.Certificate))
	}
	if err := verifyLibraryLeaf(parseLibraryLeaf(t, trusted.Certificate[0]), roots, intermediates, libraryIP); err != nil {
		t.Errorf("trusted intermediate chain: %v", err)
	}

	clientOnly, err := makeLibraryLeaf(root, libraryLeafSpec{
		cn: "client", ips: []net.IP{net.ParseIP(libraryIP)},
		eku: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyLibraryLeaf(parseLibraryLeaf(t, clientOnly.Certificate[0]), roots, nil, libraryIP); err == nil {
		t.Error("client-only certificate was accepted for server authentication")
	}

	expired, err := makeLibraryLeaf(root, libraryLeafSpec{
		cn: "expired", ips: []net.IP{net.ParseIP(libraryIP)},
		notBefore: now.Add(-48 * time.Hour), notAfter: now.Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyLibraryLeaf(parseLibraryLeaf(t, expired.Certificate[0]), roots, nil, libraryIP); err == nil {
		t.Error("expired certificate was accepted")
	}

	issued, err := makeLibraryLeaf(inter, libraryLoopbackSpec("issued"))
	if err != nil {
		t.Fatal(err)
	}
	if len(issued.Certificate) != 1 {
		t.Fatalf("issued chain has %d certificates, want only the leaf", len(issued.Certificate))
	}
	anchorRoots := x509.NewCertPool()
	anchorRoots.AddCert(inter.cert)
	if err := verifyLibraryLeaf(parseLibraryLeaf(t, issued.Certificate[0]), anchorRoots, nil, libraryIP); err != nil {
		t.Errorf("issuing intermediate as trust anchor: %v", err)
	}
	if err := verifyLibraryLeaf(parseLibraryLeaf(t, issued.Certificate[0]), roots, nil, libraryIP); err == nil {
		t.Error("leaf without its intermediate verified against the root alone")
	}

	wildcard, err := makeLibraryLeaf(root, libraryLeafSpec{cn: "wildcard", dns: []string{"*.tls.test"}})
	if err != nil {
		t.Fatal(err)
	}
	wildcardLeaf := parseLibraryLeaf(t, wildcard.Certificate[0])
	if err := verifyLibraryLeaf(wildcardLeaf, roots, nil, "one.tls.test"); err != nil {
		t.Errorf("wildcard for one label: %v", err)
	}
	if err := verifyLibraryLeaf(wildcardLeaf, roots, nil, "a.b.tls.test"); err == nil {
		t.Error("wildcard matched two labels")
	}
	partial, err := makeLibraryLeaf(root, libraryLeafSpec{cn: "partial", dns: []string{"f*.tls.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyLibraryLeaf(parseLibraryLeaf(t, partial.Certificate[0]), roots, nil, "foo.tls.test"); err == nil {
		t.Error("partial wildcard matched foo.tls.test")
	}

	ipCert, err := makeLibraryLeaf(root, libraryLoopbackSpec("ip"))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyLibraryLeaf(parseLibraryLeaf(t, ipCert.Certificate[0]), roots, nil, libraryIP); err != nil {
		t.Errorf("IP address SAN: %v", err)
	}

	cnOnly, err := makeLibraryLeaf(root, libraryLeafSpec{cn: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyLibraryLeaf(parseLibraryLeaf(t, cnOnly.Certificate[0]), roots, nil, "localhost"); err == nil {
		t.Error("common name without a SAN was accepted")
	}
}

func TestCheckLibrarySNI(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names []string
		want  string
		bad   bool
	}{
		{"dns name", []string{"localhost"}, "localhost", false},
		{"repeated dns name", []string{"localhost", "localhost"}, "localhost", false},
		{"wrong dns name", []string{"other"}, "localhost", true},
		{"no sni", []string{""}, "", false},
		{"unexpected sni", []string{"localhost"}, "", true},
		{"missing sni value", []string{""}, "localhost", true},
		{"no ClientHello", nil, "localhost", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkLibrarySNI(tc.names, tc.want)
			if (err != nil) != tc.bad {
				t.Errorf("got %v, want bad=%v", err, tc.bad)
			}
		})
	}
}
