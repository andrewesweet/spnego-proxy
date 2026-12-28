package proxy

import (
	"bufio"
	"net"
	"os"
	"testing"
	"time"
)

func openDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip(err)
	}
	return len(entries)
}

// TestLoopKeepsOneDescriptorForEachSocket checks that the loop's copies replace
// the originals, and that a tunnel the loop cannot take leaves no copy behind.
func TestLoopKeepsOneDescriptorForEachSocket(t *testing.T) {
	const tunnels = 20
	openLoopTunnels(t, 1, time.Minute, nil) // starts the loops
	before := openDescriptors(t)
	clients, servers, done := openLoopTunnels(t, tunnels, time.Minute, nil)
	if got := openDescriptors(t) - before; got != 4*tunnels { // with the outer ends
		t.Errorf("%d tunnels hold %d descriptors, want %d", tunnels, got, 4*tunnels)
	}
	for i := range clients {
		echoOnce(t, clients[i], servers[i], "up")
		_, _ = clients[i].Close(), servers[i].Close()
	}
	waitForTunnels(t, done)
	if got := openDescriptors(t) - before; got > 0 {
		t.Errorf("%d descriptors are left", got)
	}

	client, conn := newTunnelTestTCPPair(t)
	peer, server := newTunnelTestTCPPair(t)
	_ = peer.Close()
	before = openDescriptors(t)
	tunnel := newTunnel(conn, peer, bufio.NewReader(conn), bufio.NewReader(peer), time.Minute)
	if tunnel.joinLoop(func() {}) {
		t.Fatal("the loop took a closed connection")
	}
	if got := openDescriptors(t) - before; got != 0 {
		t.Errorf("a refused tunnel left %d descriptors", got)
	}
	_, _ = client.Close(), server.Close()
}

func TestLoopSocketKeepsTheClientAddress(t *testing.T) {
	_, conn := newTunnelTestTCPPair(t)
	s, err := takeSocket(conn.(*net.TCPConn))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if got, want := s.RemoteAddr().String(), conn.RemoteAddr().String(); got != want {
		t.Errorf("RemoteAddr() = %s, want %s", got, want)
	}
}
