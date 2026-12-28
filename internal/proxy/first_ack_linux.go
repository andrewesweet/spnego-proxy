package proxy

import (
	"net"
	"syscall"
)

// holdFirstAck returns a dialer whose connections send the last ACK of the
// handshake together with the first data. The proxy always has data for an
// upstream proxy at once, so the ACK needs no segment of its own. Linux can also
// reset a new connection by itself if two of its processors handle that ACK and
// the data at the same time.
//
// This is not for a direct target, which may be waiting to speak first.
func holdFirstAck(d *net.Dialer) *net.Dialer {
	if d.Control != nil || d.ControlContext != nil {
		return d
	}
	local := *d
	local.Control = func(_, _ string, conn syscall.RawConn) error {
		return conn.Control(func(fd uintptr) {
			_ = socketOption(int(fd), syscall.IPPROTO_TCP, syscall.TCP_QUICKACK, 0) // the connection works without it
		})
	}
	return &local
}
