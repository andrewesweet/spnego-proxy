package proxy

import (
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// checkKeepAlive checks the settings for a period in seconds, or that
// keep-alive is off for 0.
func checkKeepAlive(t *testing.T, conn net.Conn, seconds int) {
	t.Helper()
	raw, err := transportOf(conn).(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	check := func(level, option, want int) {
		t.Helper()
		var got int
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			got, sockErr = unix.GetsockoptInt(int(fd), level, option)
		}); err != nil {
			t.Fatal(err)
		}
		if sockErr != nil || got != want {
			t.Errorf("%T option %d = %d, %v, want %d", conn, option, got, sockErr, want)
		}
	}
	check(unix.SOL_SOCKET, unix.SO_KEEPALIVE, min(seconds, 1))
	if seconds > 0 {
		check(unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, seconds)
		check(unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, seconds)
		check(unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 9)
	}
}

func TestTunnelKeepAlive(t *testing.T) {
	client, upstream := newTunnelTestTCPPair(t)
	for _, conn := range []net.Conn{client, &upstreamTLSConn{transport: &tunnelConn{Conn: upstream}}} {
		configureKeepAlive(conn, 0)
		checkKeepAlive(t, conn, 0)
		configureKeepAlive(conn, 30*time.Second)
		checkKeepAlive(t, conn, 30)
	}
}

// TestListenerKeepAlive checks that accepted connections inherit the settings,
// and that a dialled one has none before it gets its own.
func TestListenerKeepAlive(t *testing.T) {
	for _, period := range []time.Duration{0, 1500 * time.Millisecond, 45 * time.Second} {
		l, err := Listen("127.0.0.1:0", period)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		if _, ok := l.(keepAliveListener); !ok {
			t.Fatalf("%v: connections do not inherit keep-alive", period)
		}
		client, err := NewTCPDialer(time.Second).Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()
		checkKeepAlive(t, client, 0)
		conn, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		checkKeepAlive(t, conn, int((period+time.Second-1)/time.Second))
	}
}
