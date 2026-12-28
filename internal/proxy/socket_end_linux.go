//go:build !386

package proxy

import (
	"syscall"
	"unsafe"
)

// socketPeek reads without taking the bytes away. Like socketEndWrite, it does
// not tell Go's scheduler, see socketRead.
func socketPeek(fd uintptr, p []byte) (int, syscall.Errno) {
	n, _, errno := syscall.RawSyscall6(syscall.SYS_RECVFROM, fd, uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)), //nolint:gosec // p outlives the call
		syscall.MSG_PEEK|syscall.MSG_DONTWAIT, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(n), 0
}

func socketEndWrite(fd uintptr) syscall.Errno {
	_, _, errno := syscall.RawSyscall(syscall.SYS_SHUTDOWN, fd, syscall.SHUT_WR, 0)
	return errno
}
