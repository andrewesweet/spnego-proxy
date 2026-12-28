//go:build darwin

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestGSSTokenProviderWithEphemeralKDC verifies that the macOS GSS-API code
// path can acquire a valid SPNEGO token from an ephemeral MIT KDC. This is
// the primary integration test for the darwin-only GSSTokenProvider.
func TestGSSTokenProviderWithEphemeralKDC(t *testing.T) {
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("set INTEGRATION=1 to run GSS-API integration tests")
	}
	if runGSSIntegrationSubprocess(t) {
		return
	}

	kdc := NewEphemeralKDC(t)
	defer kdc.Close()
	kdc.SetEnv(t)

	provider, err := NewGSSTokenProvider("localhost", "")
	if err != nil {
		t.Fatalf("NewGSSTokenProvider: %v", err)
	}
	defer func() { _ = provider.Close() }()

	if provider.spn != "HTTP@localhost" {
		t.Errorf("expected SPN HTTP@localhost, got %s", provider.spn)
	}

	token, err := provider.GetToken()
	if err != nil {
		t.Fatalf("GetToken: %v", err)
	}

	// Validate the SPNEGO token structure.
	decoded, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("token is not valid base64: %v", err)
	}
	if len(decoded) == 0 || decoded[0] != 0x60 {
		t.Errorf("expected SPNEGO token (ASN.1 tag 0x60), got 0x%02x", decoded[0])
	}
	if !bytes.Contains(decoded, spnegoOID) {
		t.Error("SPNEGO token does not contain the SPNEGO OID")
	}

	t.Logf("acquired valid SPNEGO token: %d bytes base64, %d bytes decoded", len(token), len(decoded))
}

// TestGSSTokenProviderExplicitSPNWithKDC verifies token acquisition when the
// SPN is passed explicitly in Kerberos principal format (HTTP/host), which
// NewGSSTokenProvider normalizes to GSS-API hostbased format (HTTP@host).
func TestGSSTokenProviderExplicitSPNWithKDC(t *testing.T) {
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("set INTEGRATION=1 to run GSS-API integration tests")
	}
	if runGSSIntegrationSubprocess(t) {
		return
	}

	kdc := NewEphemeralKDC(t)
	defer kdc.Close()
	kdc.SetEnv(t)

	provider, err := NewGSSTokenProvider("localhost", "HTTP/localhost")
	if err != nil {
		t.Fatalf("NewGSSTokenProvider: %v", err)
	}
	defer func() { _ = provider.Close() }()

	if provider.spn != "HTTP@localhost" {
		t.Errorf("expected normalized SPN HTTP@localhost, got %s", provider.spn)
	}

	token, err := provider.GetToken()
	if err != nil {
		t.Fatalf("GetToken with explicit SPN: %v", err)
	}

	decoded, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("token is not valid base64: %v", err)
	}
	if len(decoded) == 0 || decoded[0] != 0x60 {
		t.Errorf("expected SPNEGO token (ASN.1 tag 0x60), got 0x%02x", decoded[0])
	}
}

// TestGSSTokenProviderHostWithPort verifies that SPN derivation correctly
// strips the port from proxyHost when acquiring a real token. This exercises
// the extractHost → "HTTP@localhost" derivation path with a port suffix.
func TestGSSTokenProviderHostWithPort(t *testing.T) {
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("set INTEGRATION=1 to run GSS-API integration tests")
	}
	if runGSSIntegrationSubprocess(t) {
		return
	}

	kdc := NewEphemeralKDC(t)
	defer kdc.Close()
	kdc.SetEnv(t)

	provider, err := NewGSSTokenProvider("localhost:8080", "")
	if err != nil {
		t.Fatalf("NewGSSTokenProvider: %v", err)
	}
	defer func() { _ = provider.Close() }()

	if provider.spn != "HTTP@localhost" {
		t.Errorf("expected SPN HTTP@localhost, got %s", provider.spn)
	}

	token, err := provider.GetToken()
	if err != nil {
		t.Fatalf("GetToken: %v", err)
	}

	decoded, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("token is not valid base64: %v", err)
	}
	if len(decoded) == 0 || decoded[0] != 0x60 {
		t.Errorf("expected SPNEGO token (ASN.1 tag 0x60), got 0x%02x", decoded[0])
	}
}

// TestGSSTokenProviderReacquire verifies that GetToken can be called
// multiple times, producing a valid SPNEGO token each time. This catches
// stale GSS context state or credential cache file-locking issues.
func TestGSSTokenProviderReacquire(t *testing.T) {
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("set INTEGRATION=1 to run GSS-API integration tests")
	}
	if runGSSIntegrationSubprocess(t) {
		return
	}

	kdc := NewEphemeralKDC(t)
	defer kdc.Close()
	kdc.SetEnv(t)

	provider, err := NewGSSTokenProvider("localhost", "")
	if err != nil {
		t.Fatalf("NewGSSTokenProvider: %v", err)
	}
	defer func() { _ = provider.Close() }()

	for i := range 3 {
		token, err := provider.GetToken()
		if err != nil {
			t.Fatalf("GetToken call %d: %v", i+1, err)
		}

		decoded, err := base64.StdEncoding.DecodeString(token)
		if err != nil {
			t.Fatalf("call %d: token is not valid base64: %v", i+1, err)
		}
		if len(decoded) == 0 || decoded[0] != 0x60 {
			t.Errorf("call %d: expected SPNEGO token (ASN.1 tag 0x60), got 0x%02x", i+1, decoded[0])
		}
		t.Logf("call %d: acquired %d-byte SPNEGO token", i+1, len(decoded))
	}
}

// TestGSSTokenProviderMissingCache verifies that GetToken returns a clear
// error when the credential cache has been removed (simulating expired or
// missing Kerberos credentials).
func TestGSSTokenProviderMissingCache(t *testing.T) {
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("set INTEGRATION=1 to run GSS-API integration tests")
	}
	if runGSSIntegrationSubprocess(t) {
		return
	}

	kdc := NewEphemeralKDC(t)
	defer kdc.Close()
	kdc.SetEnv(t)

	// Remove the credential cache to simulate expired/missing credentials.
	if err := os.Remove(kdc.CCachePath); err != nil {
		t.Fatalf("remove ccache: %v", err)
	}

	provider, err := NewGSSTokenProvider("localhost", "")
	if err != nil {
		t.Fatalf("NewGSSTokenProvider: %v", err)
	}
	defer func() { _ = provider.Close() }()

	_, err = provider.GetToken()
	if err == nil {
		t.Fatal("expected error from GetToken with removed credential cache, got nil")
	}

	var credential *CredentialError
	if !errors.As(err, &credential) || !strings.Contains(err.Error(), "GSS-API error") ||
		!strings.Contains(err.Error(), "klist") || !strings.Contains(err.Error(), "kinit") {
		t.Fatal("missing cache must give a GSS credential error with a klist/kinit hint")
	}
	pe := tokenErrorToProxyError(err)
	t.Logf("absent test cache: HTTP %d, error=%s, cause unknown=%t", pe.statusCode, pe.errorType, errors.Is(err, errCacheUnknown))
}

// TestGSSAttemptDeadline separates the caller's time limit from the
// lifetime of the underlying native call. Only the fixture KDC is paused.
func TestGSSAttemptDeadline(t *testing.T) {
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("set INTEGRATION=1 to run GSS-API integration tests")
	}
	if runGSSIntegrationSubprocess(t) {
		return
	}
	kdc := NewEphemeralKDC(t)
	kdc.SetEnv(t)
	provider, err := NewNativeTokenProvider("localhost", "")
	if err != nil {
		t.Fatal(err)
	}
	p := NewCircuitBreakerTokenProvider(provider, CBConsecutiveFailures, CBTimeout)
	defer func() { _ = p.Close() }()
	process := kdc.kdcCmd.Process
	if err := process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = process.Signal(syscall.SIGCONT) }()

	start := time.Now()
	_, err = p.GetToken()
	elapsed := time.Since(start)
	p.mu.Lock()
	active := p.flight
	p.mu.Unlock()
	t.Logf("paused fixture KDC: waited %v, deadline=%t, native lookup still active=%t", elapsed, errors.Is(err, context.DeadlineExceeded), active != nil)
	if elapsed > 35*time.Second {
		t.Errorf("caller waited %v past the 30s attempt limit", elapsed-30*time.Second)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Skip("native lookup returned before the deadline could be observed")
	}
	if active == nil {
		return
	}
	if err := process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	select {
	case <-active.done:
		t.Log("native lookup finished after the fixture KDC resumed")
	case <-time.After(35 * time.Second):
		t.Fatal("native lookup did not finish after the fixture KDC resumed")
	}
}

// TestGSSTokenProviderUnregisteredSPN verifies that GetToken returns an
// error when the target service principal is not registered in the KDC.
func TestGSSTokenProviderUnregisteredSPN(t *testing.T) {
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("set INTEGRATION=1 to run GSS-API integration tests")
	}
	if runGSSIntegrationSubprocess(t) {
		return
	}

	kdc := NewEphemeralKDC(t)
	defer kdc.Close()
	kdc.SetEnv(t)

	// Use an SPN that was never registered as a principal in the KDC.
	provider, err := NewGSSTokenProvider("unknown.host.example", "")
	if err != nil {
		t.Fatalf("NewGSSTokenProvider: %v", err)
	}
	defer func() { _ = provider.Close() }()

	_, err = provider.GetToken()
	if err == nil {
		t.Fatal("expected error from GetToken with unregistered SPN, got nil")
	}
	t.Logf("got expected error with unregistered SPN: %v", err)
}

// TestGSSProxyChainWithEphemeralKDC verifies the full proxy chain: ephemeral
// KDC → GSSTokenProvider → handleClient → upstream receives a valid SPNEGO
// token in the Proxy-Authorization header. This is the E2E integration test
// analogous to TestProxyChainWithRealToken in gokrb5_integration_test.go.
func TestGSSProxyChainWithEphemeralKDC(t *testing.T) {
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("set INTEGRATION=1 to run GSS-API integration tests")
	}
	if runGSSIntegrationSubprocess(t) {
		return
	}

	kdc := NewEphemeralKDC(t)
	defer kdc.Close()
	kdc.SetEnv(t)

	provider, err := NewGSSTokenProvider("localhost", "")
	if err != nil {
		t.Fatalf("NewGSSTokenProvider: %v", err)
	}
	defer func() { _ = provider.Close() }()

	// Start a fake upstream proxy that captures the Proxy-Authorization and Via headers.
	gotAuth := make(chan string, 1)
	gotVia := make(chan string, 1)
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstream.Close() }()

	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			gotAuth <- "READ_ERR: " + err.Error()
			gotVia <- "READ_ERR: " + err.Error()
			return
		}
		_ = req.Body.Close()
		gotAuth <- req.Header.Get(headerProxyAuthorization)
		gotVia <- req.Header.Get(headerVia)

		resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
		_, _ = conn.Write([]byte(resp))
	}()

	// Set up the local proxy listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		handleClient(conn, Config{Upstream: upstream.Addr().String(), Provider: provider, Pseudonym: testPseudonym, DialTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second})
	}()

	// Connect and send a request through the proxy.
	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	req, _ := http.NewRequest("GET", "http://example.com/", nil)
	if err := req.WriteProxy(clientConn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(clientConn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if string(body) != "OK" {
		t.Errorf("expected body 'OK', got %q", body)
	}

	// Close client to unblock the forwarding goroutines in handleClient.
	_ = clientConn.Close()

	// Validate the Proxy-Authorization header received by upstream.
	select {
	case auth := <-gotAuth:
		if !strings.HasPrefix(auth, "Negotiate ") {
			t.Fatalf("expected Proxy-Authorization starting with 'Negotiate ', got %q", auth)
		}
		tokenPart := strings.TrimPrefix(auth, "Negotiate ")
		decoded, err := base64.StdEncoding.DecodeString(tokenPart)
		if err != nil {
			t.Fatalf("token in header is not valid base64: %v", err)
		}
		if len(decoded) == 0 || decoded[0] != 0x60 {
			t.Errorf("expected SPNEGO token to start with 0x60, got 0x%02x", decoded[0])
		}
		if !bytes.Contains(decoded, spnegoOID) {
			t.Error("SPNEGO token in header does not contain the SPNEGO OID")
		}
		t.Logf("upstream received valid SPNEGO Proxy-Authorization: %d bytes", len(decoded))
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for upstream to receive request")
	}

	// Validate the Via header was added to the forwarded request.
	wantVia := "1.1 " + testPseudonym
	select {
	case via := <-gotVia:
		if via != wantVia {
			t.Errorf("Via header = %q, want %q", via, wantVia)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for upstream Via header")
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleClient did not return within 5s")
	}
}

func TestGSSNativeStartup(t *testing.T) {
	log := captureSlog(t)
	provider, err := NewNativeTokenProvider("proxy.example:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !strings.Contains(log.String(), "using macOS GSS-API") || !strings.Contains(log.String(), "spn=HTTP@proxy.example") {
		t.Error("startup log must identify the native provider and its derived service name")
	}
}
