package proxy

import (
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTunnelKeepAlive(t *testing.T) {
	client, upstream := newTunnelTestTCPPair(t)
	for _, conn := range []net.Conn{client, &upstreamTLSConn{transport: &tunnelConn{Conn: upstream}}} {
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
		configureKeepAlive(conn, 0)
		check(unix.SOL_SOCKET, unix.SO_KEEPALIVE, 0)
		configureKeepAlive(conn, 30*time.Second)
		check(unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1)
		check(unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, 30)
		check(unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, 30)
		check(unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 9)
	}
}
