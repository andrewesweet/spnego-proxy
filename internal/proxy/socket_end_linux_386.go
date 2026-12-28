package proxy

import (
	"errors"
	"syscall"
)

// Linux on 386 has one system call for all of these, and the syscall package
// keeps it to itself. So these use its functions.

func socketPeek(fd uintptr, p []byte) (int, syscall.Errno) {
	n, _, err := syscall.Recvfrom(int(fd), p, syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
	return max(n, 0), errnoOf(err)
}

func socketEndWrite(fd uintptr) syscall.Errno {
	return errnoOf(syscall.Shutdown(int(fd), syscall.SHUT_WR))
}

func errnoOf(err error) syscall.Errno {
	var errno syscall.Errno
	errors.As(err, &errno)
	return errno
}
