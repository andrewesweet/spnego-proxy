//go:build race

package proxy

import (
	"errors"
	"syscall"
)

// The race detector takes the order of a write to a socket and the read at its
// other end from the calls of the syscall package.
func socketRead(fd uintptr, p []byte) (int, syscall.Errno) {
	return checkedCall(syscall.Read, fd, p)
}

func socketWrite(fd uintptr, p []byte) (int, syscall.Errno) {
	return checkedCall(syscall.Write, fd, p)
}

func checkedCall(call func(int, []byte) (int, error), fd uintptr, p []byte) (int, syscall.Errno) {
	for {
		n, err := call(int(fd), p)
		var errno syscall.Errno
		if errors.As(err, &errno); errno != syscall.EINTR {
			return max(n, 0), errno
		}
	}
}
