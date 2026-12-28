//go:build !linux

package proxy

import "net"

// directConn exists on Linux only.
type directConn struct{ net.Conn }

func newDirectConn(conn net.Conn) net.Conn { return conn }

func plainConn(conn net.Conn) net.Conn { return conn }

func (*directConn) sendIfSilent([]byte) (sent, waited bool, err error) {
	return false, false, net.ErrClosed
}
