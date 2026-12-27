package proxy

import (
	"errors"
	"io"
	"net"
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
