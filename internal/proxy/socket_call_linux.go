//go:build !race

package proxy

import (
	"syscall"
	"unsafe"
)

// socketRead and socketWrite call the kernel for a socket that never blocks,
// without telling Go's scheduler. p is not empty.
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
