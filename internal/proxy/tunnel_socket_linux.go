package proxy

import "golang.org/x/sys/unix"

// POLLERR is visible even behind unread data. Peeking at that data
// would hide a reset, and fetching SO_ERROR would consume the error.
func tcpAborted(fd int, writeOpen bool) bool {
	set := [1]unix.PollFd{{Fd: int32(fd)}} //nolint:gosec // file descriptors are signed ints
	if n, _ := unix.Poll(set[:], 0); n <= 0 {
		return false
	}
	mask := int16(unix.POLLERR)
	// Linux reports POLLHUP after a copy consumed ECONNRESET. A
	// normal FIN can give HUP only after we have ended our sending too.
	if writeOpen {
		mask |= unix.POLLHUP
	}
	return set[0].Revents&mask != 0
}

func pendingWrite(fd int) (int, error) {
	return unix.IoctlGetInt(fd, unix.TIOCOUTQ)
}
