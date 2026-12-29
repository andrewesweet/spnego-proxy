//go:build linux || darwin

package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"syscall"
	"testing"
	"time"
)

// TCP reports a reset once. The write loop may already have consumed it
// when the read loop sees EOF, before the coordinator sees the write error.
func TestTunnelResetConsumedBeforeEOF(t *testing.T) {
	client, conn := newTunnelTestTCPPair(t)
	peer, far := newTunnelTestTCPPair(t)
	if err := client.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var buf [1]byte
	if _, err := conn.Read(buf[:]); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("reset: %v", err)
	}
	if _, err := conn.Read(buf[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("after reset: %v", err)
	}
	tunnel := newTunnel(conn, peer, nil, nil, time.Second)
	tunnel.finished[0] = true
	tunnel.ended(halfResult{direction: 0})
	if tunnel.reason != "client_aborted" {
		t.Fatalf("end reason %q, want client_aborted", tunnel.reason)
	}
	tunnel.drain()
	_ = far.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := far.Read(buf[:]); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("far side: %v, want reset", err)
	}
}

func TestResetOfTheDestinationIsTheReason(t *testing.T) {
	_, client := newTunnelTestTCPPair(t)
	peer, server := newTunnelTestTCPPair(t)
	resetConn(peer)
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := server.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("reset: %v", err)
	}
	tunnel := newTunnel(client, server, nil, nil, time.Second)
	tunnel.ended(halfResult{0, errTunnelIdle})
	if tunnel.reason != "remote_aborted" {
		t.Errorf("end reason %q, want remote_aborted", tunnel.reason)
	}
}

// An unanswered CONNECT ends quietly at D. A partial HTTP/1.0 refusal
// has to reset instead, since EOF would complete the response.
func TestDrainWaitsForThePeer(t *testing.T) {
	_, client := newTunnelTestTCPPair(t)
	peer, server := newTunnelTestTCPPair(t)
	_ = server.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	sent, err := server.Write(make([]byte, 1<<20))
	if !isTimeoutError(err) {
		t.Fatalf("the peer took %d bytes, %v", sent, err)
	}
	tunnel := newTunnel(client, server, nil, nil, time.Second)
	tunnel.cut("client_aborted")
	tunnel.finished[0] = true
	tunnel.drain()
	if tunnel.closed[1] {
		t.Error("bytes on their way were dropped")
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := io.CopyN(io.Discard, peer, int64(sent)); err != nil {
		t.Errorf("%d of %d bytes arrived, %v", n, sent, err)
	}
	for end := time.Now().Add(lingerTimeout / 2); !tunnel.closed[1]; time.Sleep(time.Millisecond) {
		if tunnel.drain(); time.Now().After(end) {
			t.Fatal("the tunnel stays open after the last byte")
		}
	}
}

func TestTunnelShutdownBeforeCommit(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(map[bool]string{false: "waiting", true: "partial"}[partial], func(t *testing.T) {
			asked := make(chan struct{})
			const response = "HTTP/1.0 403 Forbidden\r\n\r\npartial"
			upstream := startRawTCPServer(t, func(conn net.Conn) {
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				_ = req.Body.Close()
				close(asked)
				if partial {
					_, _ = io.WriteString(conn, response)
				}
				_, _ = conn.Read(make([]byte, 1))
			})
			cfg := defaultTestConfig(upstream.Addr(), &stubTokenProvider{token: "test-token"})
			addr, shutdown, served := startServeForTest(t, cfg, 0)
			client := dialRawClient(t, addr)
			if _, err := io.WriteString(client, "CONNECT example.com:443 HTTP/1.0\r\nHost: example.com:443\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			select {
			case <-asked:
			case <-time.After(rawIOTimeout):
				t.Fatal("no CONNECT")
			}
			reader := bufio.NewReader(client)
			want := error(io.EOF)
			if partial {
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						t.Fatal(err)
					}
					if line == "\r\n" {
						break
					}
				}
				body := make([]byte, len("partial"))
				if _, err := io.ReadFull(reader, body); err != nil || string(body) != "partial" {
					t.Fatalf("refusal body %q, %v", body, err)
				}
				want = syscall.ECONNRESET
			}
			shutdown()
			waitServe(t, served, time.Second)
			if _, err := reader.ReadByte(); !errors.Is(err, want) {
				t.Fatalf("shutdown read returned %v, want %v", err, want)
			}
		})
	}
}

func TestTunnelSocketFINIsNotReset(t *testing.T) {
	client, peer := newTunnelTestTCPPair(t)
	if !acknowledged(peer) {
		t.Fatal("a fresh socket has unsent bytes")
	}
	if err := closeWrite(client); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected FIN: %v", err)
	}
	if socketAborted(peer, true) {
		t.Fatal("treated FIN as a reset")
	}
	if _, err := peer.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
}

func TestTunnelSocketResetBehindData(t *testing.T) {
	client, peer := newTunnelTestTCPPair(t)
	if _, err := client.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	deadline := time.Now().Add(time.Second)
	for !socketAborted(peer, true) {
		if time.Now().After(deadline) {
			t.Fatal("missed reset with data still queued")
		}
		time.Sleep(time.Millisecond)
	}
}
