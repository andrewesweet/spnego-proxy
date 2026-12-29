//go:build !race

package proxy

import (
	"syscall"
	"unsafe"
)

// Go's scheduler wakes a thread for a system call that it knows of. The socket never blocks, so
// the scheduler need not know.
func socketRead(fd uintptr, p []byte) (int, syscall.Errno) {
	return socketCall(syscall.SYS_READ, fd, p)
}

func socketWrite(fd uintptr, p []byte) (int, syscall.Errno) {
	return socketCall(syscall.SYS_WRITE, fd, p)
}

func socketCall(call, fd uintptr, p []byte) (int, syscall.Errno) {
	for {
		n, _, errno := syscall.RawSyscall(call, fd, uintptr(unsafe.Pointer(&p[0])), uintptr(len(p))) //nolint:gosec // p outlives the call
		if errno == 0 {
			return int(n), 0
		}
		if errno != syscall.EINTR {
			return 0, errno
		}
	}
}
