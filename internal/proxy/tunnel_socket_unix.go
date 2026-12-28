//go:build linux || darwin

package proxy

import "net"

// withSocket calls f with the descriptor of a TCP connection. ok is false if
// conn is something else.
func withSocket(conn net.Conn, f func(fd uintptr)) (ok bool, err error) {
	switch c := conn.(type) {
	case interface{ Control(func(fd uintptr)) error }:
		return true, c.Control(f)
	case *net.TCPConn:
		raw, err := c.SyscallConn()
		if err == nil {
			err = raw.Control(f)
		}
		return true, err
	}
	return false, nil
}

func socketAborted(conn net.Conn, writeOpen bool) bool {
	aborted := false
	_, err := withSocket(transportOf(conn), func(fd uintptr) {
		aborted = tcpAborted(int(fd), writeOpen)
	})
	return aborted || err != nil
}

func acknowledged(conn net.Conn) bool {
	empty := false
	ok, err := withSocket(conn, func(fd uintptr) {
		n, err := pendingWrite(int(fd))
		empty = err == nil && n == 0
	})
	return !ok || err != nil || empty
}
