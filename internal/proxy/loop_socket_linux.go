package proxy

import (
	"cmp"
	"math"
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

// number returns the descriptor in the size that it has in C.
func (s *loopSocket) number() int32 { return int32(s.fd) } //nolint:gosec // see above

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

// newLoopSocket returns a socket for a connection to the given address, with the
// settings that dialUpstream and configureKeepAlive give theirs.
func newLoopSocket(to netip.AddrPort, keepAlive time.Duration) (*loopSocket, error) {
	family := syscall.AF_INET
	if to.Addr().Is6() {
		family = syscall.AF_INET6
	}
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	s := &loopSocket{fd: fd, remote: to}
	_ = socketOption(fd, syscall.IPPROTO_TCP, syscall.TCP_QUICKACK, 0) // see holdFirstAck
	errno := socketOption(fd, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
	if keepAlive > 0 {
		seconds := int32(min((keepAlive+time.Second-1)/time.Second, math.MaxInt32)) //nolint:gosec // as in inheritKeepAlive
		errno = cmp.Or(errno,
			socketOption(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE, seconds),
			socketOption(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL, seconds),
			socketOption(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT, keepAliveProbes),
			socketOption(fd, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1))
	}
	if errno != 0 {
		_ = s.Close()
		return nil, os.NewSyscallError("setsockopt", errno)
	}
	return s, nil
}

func (s *loopSocket) Close() error {
	if s.fd < 0 {
		return net.ErrClosed
	}
	fd := s.fd
	s.fd = -1
	// It does not block, see socketRead.
	if _, _, errno := syscall.RawSyscall(syscall.SYS_CLOSE, uintptr(fd), 0, 0); errno != 0 {
		return os.NewSyscallError("close", errno)
	}
	return nil
}

func (s *loopSocket) CloseWrite() error {
	if s.fd < 0 {
		return net.ErrClosed
	}
	if errno := socketEndWrite(uintptr(s.fd)); errno != 0 {
		return os.NewSyscallError("shutdown", errno)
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

// opError gives an error of the socket the form that the net package gives it.
func (s *loopSocket) opError(op string, errno syscall.Errno) error {
	e := &net.OpError{Op: op, Net: "tcp", Addr: s.RemoteAddr(), Err: os.NewSyscallError(op, errno)}
	if local, err := syscall.Getsockname(s.fd); err == nil {
		switch a := local.(type) {
		case *syscall.SockaddrInet4:
			e.Source = &net.TCPAddr{IP: a.Addr[:], Port: a.Port}
		case *syscall.SockaddrInet6:
			e.Source = &net.TCPAddr{IP: a.Addr[:], Port: a.Port}
		}
	}
	return e
}

// netConn returns the connection of the net package for the socket, and closes s.
// failed is an error that a read has taken from the socket, or nil.
func (s *loopSocket) netConn(cfg *Config, failed error) (net.Conn, error) {
	if s.fd < 0 {
		return nil, net.ErrClosed
	}
	file := os.NewFile(uintptr(s.fd), "socket") // it owns the descriptor now
	s.fd = -1
	defer file.Close() //nolint:errcheck // nobody can do anything about it
	conn, err := net.FileConn(file)
	if err != nil {
		return nil, err
	}
	configureKeepAlive(conn, cfg.KeepAlive)
	if failed != nil || conn.RemoteAddr() == nil {
		return brokenConn{conn, s.RemoteAddr(), failed}, nil
	}
	return conn, nil
}
