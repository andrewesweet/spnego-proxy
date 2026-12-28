//go:build linux || darwin

package proxy

import "net"

func socketAborted(conn net.Conn, writeOpen bool) bool {
	tcp, ok := transportOf(conn).(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return true
	}
	aborted := false
	err = raw.Control(func(fd uintptr) {
		aborted = tcpAborted(int(fd), writeOpen)
	})
	return aborted || err != nil
}

func acknowledged(conn net.Conn) bool {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return true
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return true
	}
	empty := false
	err = raw.Control(func(fd uintptr) {
		n, err := pendingWrite(int(fd))
		empty = err == nil && n == 0
	})
	return err != nil || empty
}
