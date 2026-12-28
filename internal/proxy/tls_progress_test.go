package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// readerFunc is a function that reads.
type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// lateTickets delays the second write of a TLS 1.3 server, if there is a delay. That
// one holds the session tickets.
type lateTickets struct {
	net.Conn
	delay  time.Duration
	writes int
}

func (c *lateTickets) Write(p []byte) (int, error) {
	if c.writes++; c.writes == 2 && c.delay > 0 {
		late := bytes.Clone(p)
		go func() {
			time.Sleep(c.delay)
			_, _ = c.Conn.Write(late)
		}()
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// TUNNEL-16. Only bytes of the tunnel are progress. A TLS record that carries none
// must not set the idle clock back, whoever sends it.
func TestTLSRecordsWithoutTunnelBytesAreNoProgress(t *testing.T) {
	const timeout, event = 5 * time.Second, 3 * time.Second
	for _, tc := range []struct {
		name                              string
		version                           uint16
		upstreamEnds, clientEnds, tickets bool
	}{
		{name: "silence", version: tls.VersionTLS13},
		{name: "the upstream ends", version: tls.VersionTLS13, upstreamEnds: true},
		{name: "the client ends", version: tls.VersionTLS13, clientEnds: true},
		{name: "session tickets", version: tls.VersionTLS13, tickets: true},
		{name: "silence, TLS 1.2", version: tls.VersionTLS12},
		{name: "the client ends, TLS 1.2", version: tls.VersionTLS12, clientEnds: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				certPEM, keyPEM := generateTestCert(t)
				cert, err := tls.X509KeyPair(certPEM, keyPEM)
				if err != nil {
					t.Fatal(err)
				}
				roots := x509.NewCertPool()
				roots.AppendCertsFromPEM(certPEM)
				near, far := net.Pipe()
				cfg := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
				served := &lateTickets{Conn: far}
				srvCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tc.version}
				if tc.tickets {
					served.delay = event
					srvCfg.ClientAuth = tls.RequestClientCert                // or they are in the first write
					cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1) // Go sends none without
				}
				server := tls.Server(served, srvCfg)
				transport := &tunnelConn{Conn: near, tlsTransport: true}
				peer := &upstreamTLSConn{Conn: wholeRecords(transport, cfg), transport: transport}
				go func() {
					go func() { _, _ = io.Copy(io.Discard, server) }()
					if tc.upstreamEnds {
						time.Sleep(event)
						_ = server.CloseWrite()
					}
				}()
				if err := peer.Handshake(); err != nil {
					t.Fatal(err)
				}
				client, conn := net.Pipe()
				go func() { _, _ = io.Copy(io.Discard, client) }()
				start, sent := time.Now(), false
				upload := readerFunc(func(p []byte) (int, error) {
					if !sent {
						sent = true
						p[0] = 'x'
						return 1, nil
					}
					if tc.clientEnds {
						time.Sleep(event)
						return 0, io.EOF
					}
					return conn.Read(p)
				})
				forwardTunnel(conn, peer, bufio.NewReader(upload), bufio.NewReader(peer), timeout)
				if took := time.Since(start); took < timeout || took > timeout+time.Second {
					t.Errorf("the tunnel ended %v after its last byte, want %v", took, timeout)
				}
				if tc.tickets && served.writes != 2 {
					t.Error("the server sent no tickets")
				}
				_, _ = client.Close(), far.Close()
			})
		})
	}
}

// The boundaries of the records are the same however the bytes arrive.
func TestTLSRecordBoundaries(t *testing.T) {
	var stream []byte
	ends := map[int]bool{0: true}
	for _, size := range []int{0, 1, 19, 300, 0, 2} {
		stream = append(stream, 23, 3, 3, byte(size>>8), byte(size))
		stream = append(stream, make([]byte, size)...)
		ends[len(stream)] = true
	}
	for step := 1; step <= len(stream); step++ {
		var r tlsRecords
		for at := 0; at < len(stream); {
			next := min(at+step, len(stream))
			r.follow(stream[at:next])
			if at = next; r.whole() != ends[at] {
				t.Fatalf("steps of %d: whole after %d octets: %t", step, at, r.whole())
			}
		}
	}
}
