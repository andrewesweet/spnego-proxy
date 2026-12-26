package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// heldConn collects writes while hold is set and sends them with the next one.
type heldConn struct {
	net.Conn
	hold bool
	held []byte
}

func (c *heldConn) Write(p []byte) (int, error) {
	c.held = append(c.held, p...)
	if c.hold {
		return len(p), nil
	}
	_, err := c.Conn.Write(c.held)
	c.held = nil
	return len(p), err
}

// TestUnsolicitedBytesDoNotAnswerNextRequest checks that bytes sent after a
// complete response are never the answer to the next request (RFC 9112 §9.2),
// and that the next request gets its own answer on a new connection. It also
// covers a server that closes the connection between two requests.
func TestUnsolicitedBytesDoNotAnswerNextRequest(t *testing.T) {
	const (
		first = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst"
		extra = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nextra"
	)
	servers := []struct {
		name string
		send func(net.Conn)
	}{
		{"same write", func(c net.Conn) { _, _ = io.WriteString(c, first+extra) }},
		{"two TLS records in one segment", func(c net.Conn) {
			tc, ok := c.(*tls.Conn)
			if !ok {
				_, _ = io.WriteString(c, first+extra)
				return
			}
			held := tc.NetConn().(*heldConn)
			held.hold = true
			_, _ = io.WriteString(c, first)
			_, _ = io.WriteString(c, extra)
			held.hold = false
			_, _ = held.Write(nil)
		}},
		{"later write", func(c net.Conn) {
			_, _ = io.WriteString(c, first)
			time.Sleep(20 * time.Millisecond)
			_, _ = io.WriteString(c, extra)
		}},
		{"larger than the read buffer", func(c net.Conn) {
			_, _ = io.WriteString(c, first+strings.Repeat(extra, 1000))
		}},
		{"close", func(c net.Conn) {
			_, _ = io.WriteString(c, first)
			_ = c.Close()
		}},
	}
	certPEM, keyPEM := generateTestCert(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load key pair: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)

	for _, server := range servers {
		for _, route := range []string{"upstream", "upstream TLS", "direct"} {
			t.Run(server.name+"/"+route, func(t *testing.T) {
				var conns atomic.Int64
				sent := make(chan struct{}, 2)
				srv := startRawTCPServer(t, func(conn net.Conn) {
					conns.Add(1)
					if route == "upstream TLS" {
						conn = tls.Server(&heldConn{Conn: conn}, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
					}
					br := bufio.NewReader(conn)
					for {
						req, err := http.ReadRequest(br)
						if err != nil {
							return
						}
						if strings.HasSuffix(req.URL.Path, "/one") {
							server.send(conn)
							sent <- struct{}{}
						} else {
							_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
						}
					}
				})
				cfg := defaultTestConfig(srv.Addr(), &stubTokenProvider{token: "test-token"})
				host := "example.test"
				switch route {
				case "direct":
					cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
					host = srv.Addr()
				case "upstream TLS":
					cfg.UpstreamTLS.Enabled = true
					cfg.UpstreamTLS.TLSConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
				}
				addr, _, _ := startServeForTest(t, cfg, time.Second)
				client := dialRawClient(t, addr)
				br := bufio.NewReader(client)
				for _, path := range []string{"/one", "/two"} {
					writeProxyGet(t, client, host, path)
					resp, err := http.ReadResponse(br, nil)
					if err != nil {
						t.Fatalf("read response to %s: %v", path, err)
					}
					body, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if err != nil {
						t.Fatalf("read body for %s: %v", path, err)
					}
					want := map[string]string{"/one": "first", "/two": "second"}[path]
					if string(body) != want {
						t.Errorf("answer to %s = %q, want %q", path, body, want)
					}
					if path == "/one" {
						// The write has returned; on a busy host the kernel may
						// deliver it a little later.
						<-sent
						time.Sleep(100 * time.Millisecond)
					}
				}
				if got := conns.Load(); got != 2 {
					t.Errorf("server saw %d connections, want 2", got)
				}
			})
		}
	}
}
