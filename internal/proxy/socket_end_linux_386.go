package proxy

import (
	"errors"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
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

func socketOption(fd, level, name int, value int32) syscall.Errno {
	return errnoOf(syscall.SetsockoptInt(fd, level, name, int(value)))
}

func socketConnect(fd int, to netip.AddrPort) syscall.Errno {
	if to.Addr().Is4() {
		return errnoOf(syscall.Connect(fd, &syscall.SockaddrInet4{Port: int(to.Port()), Addr: to.Addr().As4()}))
	}
	return errnoOf(syscall.Connect(fd, &syscall.SockaddrInet6{Port: int(to.Port()), Addr: to.Addr().As16()}))
}

func errnoOf(err error) syscall.Errno {
	var errno syscall.Errno
	errors.As(err, &errno)
	return errno
}

func socketPoll(set *unix.PollFd) bool {
	one := []unix.PollFd{*set}
	n, _ := unix.Poll(one, 0)
	*set = one[0]
	return n > 0
}

func socketAccept(fd int) (*loopSocket, syscall.Errno) {
	n, from, err := syscall.Accept4(fd, syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC)
	if err != nil {
		return nil, errnoOf(err)
	}
	s := &loopSocket{fd: n}
	switch a := from.(type) {
	case *syscall.SockaddrInet4:
		s.remote = netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port)) //nolint:gosec // a port
	case *syscall.SockaddrInet6:
		s.remote = netip.AddrPortFrom(withZone(netip.AddrFrom16(a.Addr), a.ZoneId), uint16(a.Port)) //nolint:gosec // a port
	}
	return s, 0
}
