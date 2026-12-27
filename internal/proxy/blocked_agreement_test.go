package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// Hold the agreement after its first byte. The TCP peer is independent
// of the client, whose pipe applies back-pressure deterministically.
func TestBlockedConnectAgreement(t *testing.T) {
	for _, mode := range []string{"upload", "abort", "resume"} {
		t.Run(mode, func(t *testing.T) {
			client, server := net.Pipe()
			peer, upstream := newTunnelTestTCPPair(t)
			force, stop := context.WithCancel(t.Context())
			s := &ClientSession{conn: server, reqReader: newHeadReader(server), cfg: Config{force: force}}
			req := &http.Request{Method: "CONNECT", Host: "example.test:443"}
			response := &http.Response{ProtoMajor: 1, ProtoMinor: 1, StatusCode: 200, Header: http.Header{"X-Route": {"north"}}}
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.commitTunnel(req, peer, newHeadReader(peer), response, nil, false)
				if s.tunnel != nil {
					s.tunnel.run()
				}
			}()
			defer func() {
				stop()
				_ = client.Close()
				_ = server.Close()
				_ = upstream.Close()
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Error("blocked at cleanup")
				}
			}()
			_ = client.SetReadDeadline(time.Now().Add(time.Second))
			var buf [1]byte
			if _, err := io.ReadFull(client, buf[:]); err != nil || buf[0] != 'H' {
				t.Fatalf("first byte: %v", err)
			}
			switch mode {
			case "upload":
				_ = client.SetWriteDeadline(time.Now().Add(time.Second))
				if _, err := client.Write([]byte("a")); err != nil {
					t.Fatalf("upload held behind header: %v", err)
				}
				_ = upstream.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := io.ReadFull(upstream, buf[:]); err != nil || buf[0] != 'a' {
					t.Fatalf("upload not relayed: %v", err)
				}
			case "abort":
				resetConn(upstream)
				select {
				case <-done:
				case <-time.After(lingerTimeout + time.Second):
					t.Error("relay still waiting for header write after upstream reset and drain allowance")
				}
			case "resume":
				resetConn(upstream)
				time.Sleep(75 * time.Millisecond)
				const want = "TTP/1.1 200 OK\r\nX-Route: north\r\n\r\n"
				out := make([]byte, len(want))
				if _, err := io.ReadFull(client, out); err != nil || string(out) != want {
					t.Fatalf("header lost: %v", err)
				}
			}
		})
	}
}
