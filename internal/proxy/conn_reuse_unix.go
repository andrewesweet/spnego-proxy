//go:build unix

package proxy

import (
	"io"
	"net"
	"syscall"
	"time"
)

// checkSocketSilent looks at the socket without taking bytes from it. It
// returns nil when the socket is open and has nothing to read.
func checkSocketSilent(conn net.Conn) error {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return readUntil(conn, time.Now().Add(time.Millisecond))
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var n int
	var peekErr error
	err = raw.Control(func(fd uintptr) {
		var b [1]byte
		for {
			n, _, peekErr = syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
			if peekErr != syscall.EINTR {
				return
			}
		}
	})
	switch {
	case err != nil:
		return err
	case peekErr == syscall.EAGAIN || peekErr == syscall.EWOULDBLOCK:
		return nil
	case peekErr != nil:
		return peekErr
	case n == 0:
		return io.EOF
	default:
		return errUnsolicitedBytes
	}
}
