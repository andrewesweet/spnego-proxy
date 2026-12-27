//go:build linux || darwin

package proxy

import (
	"net"
	"runtime"

	"golang.org/x/sys/unix"
)

// POLLERR is visible even behind unread data. Peeking at that data
// would hide a reset, and fetching SO_ERROR would consume the error.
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
		fdset := [1]unix.PollFd{{Fd: int32(fd)}} //nolint:gosec // file descriptors are signed ints
		if n, _ := unix.Poll(fdset[:], 0); n > 0 {
			mask := int16(unix.POLLERR)
			// Linux reports POLLHUP after the other goroutine has
			// consumed ECONNRESET. A normal FIN can give HUP only
			// after we have ended our sending too.
			if runtime.GOOS == "linux" && writeOpen {
				mask |= unix.POLLHUP
			}
			aborted = fdset[0].Revents&mask != 0
		}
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
		n, err := unix.IoctlGetInt(int(fd), unix.TIOCOUTQ)
		empty = err == nil && n == 0
	})
	return err != nil || empty
}
