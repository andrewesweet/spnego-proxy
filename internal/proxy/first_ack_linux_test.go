package proxy

import (
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestFirstAckWaitsForData counts the segments of a connection to an upstream
// proxy that has no data yet: the SYN and no ACK. The kernel sends the ACK after
// 40 ms at the latest, so a slow machine gets more than one try.
func TestFirstAckWaitsForData(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // end of the test
	segments := func(fd int) uint32 {
		info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			t.Fatal(err)
		}
		return info.Segs_out
	}
	ways := map[string]func() uint32{
		"dial": func() (n uint32) {
			conn, err := dialUpstream(l.Addr().String(), UpstreamTLSConfig{Dialer: NewTCPDialer(time.Second)})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close() //nolint:errcheck // end of the test
			raw, err := conn.(*net.TCPConn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			_ = raw.Control(func(fd uintptr) { n = segments(int(fd)) })
			return n
		},
		"event loop": func() uint32 {
			to := netip.MustParseAddrPort(l.Addr().String())
			s, err := newLoopSocket(to, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close() //nolint:errcheck // end of the test
			if errno := socketConnect(s.fd, to); errno != 0 && errno != syscall.EINPROGRESS {
				t.Fatal(errno)
			}
			return segments(s.fd)
		},
	}
	for name, connect := range ways {
		held := false
		for range 5 {
			held = held || connect() == 1
		}
		if !held {
			t.Errorf("%s: the last ACK of the handshake has a segment of its own", name)
		}
	}
}
