//go:build !386

package proxy

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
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

func socketOption(fd, level, name int, value int32) syscall.Errno {
	_, _, errno := syscall.RawSyscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), uintptr(level), uintptr(name),
		uintptr(unsafe.Pointer(&value)), unsafe.Sizeof(value), 0) //nolint:gosec // value outlives the call
	return errno
}

// socketConnect begins a connection of a socket that does not block.
func socketConnect(fd int, to netip.AddrPort) syscall.Errno {
	var sa [28]byte // a sockaddr_in6, the larger one
	size := 16
	binary.BigEndian.PutUint16(sa[2:], to.Port())
	if to.Addr().Is4() {
		binary.NativeEndian.PutUint16(sa[:], syscall.AF_INET)
		copy(sa[4:], to.Addr().AsSlice())
	} else {
		size = len(sa)
		binary.NativeEndian.PutUint16(sa[:], syscall.AF_INET6)
		copy(sa[8:], to.Addr().AsSlice())
	}
	_, _, errno := syscall.RawSyscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa)), uintptr(size)) //nolint:gosec // sa outlives the call
	return errno
}

// socketPoll reports whether there is an event for set now.
func socketPoll(set *unix.PollFd) bool {
	var now syscall.Timespec
	n, _, errno := syscall.RawSyscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(set)), 1, uintptr(unsafe.Pointer(&now)), 0, 0, 0) //nolint:gosec // both outlive the call
	return errno == 0 && n > 0
}

// socketAccept takes a client from a listening socket that does not block.
func socketAccept(fd int) (*loopSocket, syscall.Errno) {
	var sa [28]byte // a sockaddr_in6, the larger one
	size := uint32(len(sa))
	n, _, errno := syscall.RawSyscall6(syscall.SYS_ACCEPT4, uintptr(fd), uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&size)), //nolint:gosec // both outlive the call
		syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0, 0)
	if errno != 0 {
		return nil, errno
	}
	s := &loopSocket{fd: int(n)}
	port := binary.BigEndian.Uint16(sa[2:])
	if binary.NativeEndian.Uint16(sa[:]) == syscall.AF_INET {
		s.remote = netip.AddrPortFrom(netip.AddrFrom4([4]byte(sa[4:8])), port)
	} else {
		s.remote = netip.AddrPortFrom(withZone(netip.AddrFrom16([16]byte(sa[8:24])), binary.NativeEndian.Uint32(sa[24:])), port)
	}
	return s, 0
}
