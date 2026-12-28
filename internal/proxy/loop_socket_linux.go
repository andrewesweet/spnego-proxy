package proxy

import (
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"
)

// loopSocket is the socket of a tunnel that an event loop carries. Go's own
// connection has a record for its poller, with two timers, a lock and both
// addresses in several parts. An open tunnel needs none of them, and they were
// half of its memory. The loop does the reading and writing, and has clocks of
// its own.
//
// Only the goroutine of the loop uses it.
type loopSocket struct {
	fd     int // -1 once it is closed
	remote netip.AddrPort
}

// takeSocket returns another descriptor for the socket of conn. The connection
// lasts until both are closed, so the caller can close conn.
func takeSocket(conn *net.TCPConn) (*loopSocket, error) {
	remote, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, net.ErrClosed
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	s := &loopSocket{fd: -1, remote: remote.AddrPort()}
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		var n uintptr
		if n, _, errno = syscall.RawSyscall(syscall.SYS_FCNTL, fd, syscall.F_DUPFD_CLOEXEC, 0); errno == 0 {
			s.fd = int(n)
		}
	}); err != nil {
		return nil, err
	}
	if errno != 0 {
		return nil, os.NewSyscallError("fcntl", errno)
	}
	return s, nil
}

func (s *loopSocket) Close() error {
	if s.fd < 0 {
		return net.ErrClosed
	}
	fd := s.fd
	s.fd = -1
	return s.result("close", syscall.SYS_CLOSE, fd, 0)
}

func (s *loopSocket) CloseWrite() error {
	if s.fd < 0 {
		return net.ErrClosed
	}
	return s.result("shutdown", syscall.SYS_SHUTDOWN, s.fd, syscall.SHUT_WR)
}

// result makes a call that does not block, see socketRead.
func (s *loopSocket) result(name string, call uintptr, fd, arg int) error {
	if _, _, errno := syscall.RawSyscall(call, uintptr(fd), uintptr(arg), 0); errno != 0 {
		return os.NewSyscallError(name, errno)
	}
	return nil
}

// Control lets the checks of a socket use the descriptor.
func (s *loopSocket) Control(f func(fd uintptr)) error {
	if s.fd < 0 {
		return net.ErrClosed
	}
	f(uintptr(s.fd))
	return nil
}

func (s *loopSocket) SetLinger(seconds int) error {
	if s.fd < 0 {
		return net.ErrClosed
	}
	return os.NewSyscallError("setsockopt", syscall.SetsockoptLinger(s.fd, syscall.SOL_SOCKET, syscall.SO_LINGER,
		&syscall.Linger{Onoff: 1, Linger: int32(seconds)})) //nolint:gosec // only 0 is used
}

func (s *loopSocket) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(s.remote) }

// The rest of net.Conn. The loop reads and writes the descriptor, and never
// waits for it, so a deadline means nothing here.

func (s *loopSocket) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (s *loopSocket) Write([]byte) (int, error)        { return 0, net.ErrClosed }
func (s *loopSocket) LocalAddr() net.Addr              { return nil }
func (s *loopSocket) SetDeadline(time.Time) error      { return nil }
func (s *loopSocket) SetReadDeadline(time.Time) error  { return nil }
func (s *loopSocket) SetWriteDeadline(time.Time) error { return nil }
