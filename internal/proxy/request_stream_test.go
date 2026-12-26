package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// TestRequestBodyStreamed checks that the first part of a request body reaches
// the server while the client still holds back the rest.
func TestRequestBodyStreamed(t *testing.T) {
	certPEM, keyPEM := generateTestCert(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load key pair: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)

	for _, route := range []string{"upstream", "upstream TLS", "direct"} {
		t.Run(route, func(t *testing.T) {
			parts := make(chan string, 2)
			srv := startRawTCPServer(t, func(conn net.Conn) {
				if route == "upstream TLS" {
					conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				}
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				for range 2 {
					part := make([]byte, 5)
					if _, err := io.ReadFull(req.Body, part); err != nil {
						return
					}
					parts <- string(part)
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\n\r\n")
			})
			cfg := defaultTestConfig(srv.Addr(), &stubTokenProvider{token: "test-token"})
			switch route {
			case "direct":
				cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
			case "upstream TLS":
				cfg.UpstreamTLS.Enabled = true
				cfg.UpstreamTLS.TLSConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
			}
			addr, _, _ := startServeForTest(t, cfg, time.Second)
			client := dialRawClient(t, addr)
			if _, err := fmt.Fprintf(client, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: 10\r\n\r\n", srv.Addr(), srv.Addr()); err != nil {
				t.Fatalf("write head: %v", err)
			}
			for _, part := range []string{"first", "later"} {
				if _, err := io.WriteString(client, part); err != nil {
					t.Fatalf("write body: %v", err)
				}
				select {
				case got := <-parts:
					if got != part {
						t.Errorf("server read %q, want %q", got, part)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("%q did not reach the server while the rest was held back", part)
				}
			}
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			_ = resp.Body.Close()
			assertStatusCode(t, resp, http.StatusNoContent)
		})
	}
}
