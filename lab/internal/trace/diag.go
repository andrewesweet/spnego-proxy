package trace

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"syscall"
)

// sock is what the kernel says about one TCP socket.
type sock struct {
	found  bool
	state  int
	tx, rx int64 // bytes not yet acknowledged, bytes not yet read
	owned  bool  // a process holds it
}

// gone reports whether the process has closed the socket. One that it has not
// accepted yet has no owner either, but it is still open.
func (s sock) gone() bool {
	const established, synReceived, closeWait = 1, 3, 8
	open := s.found && (s.state == established || s.state == synReceived || s.state == closeWait)
	return !s.owned && !open
}

// diag asks the kernel about single sockets by netlink (sock_diag(7)). To read
// /proc/net/tcp instead walks the whole table and takes milliseconds.
type diag struct {
	mu  sync.Mutex
	fd  int
	seq uint32
}

var kernel = sync.OnceValues(func() (*diag, error) {
	const netlinkSockDiag = 4
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, netlinkSockDiag)
	if err != nil {
		return nil, err
	}
	timeout := syscall.Timeval{Sec: 1}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return nil, err
	}
	return &diag{fd: fd}, nil
})

// ask returns the state of the IPv4 socket that has these two addresses.
func (d *diag) ask(local, remote *net.TCPAddr) (sock, error) {
	const (
		byFamily = 20 // SOCK_DIAG_BY_FAMILY
		length   = 16 + 56
	)
	a, b := local.IP.To4(), remote.IP.To4()
	if a == nil || b == nil {
		return sock{}, errors.New("not an IPv4 socket")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seq++
	req := make([]byte, length)
	ne := binary.NativeEndian
	ne.PutUint32(req[0:], length)
	ne.PutUint16(req[4:], byFamily)
	ne.PutUint16(req[6:], syscall.NLM_F_REQUEST)
	ne.PutUint32(req[8:], d.seq)
	req[16], req[17] = syscall.AF_INET, syscall.IPPROTO_TCP
	ne.PutUint32(req[20:], 0xffffffff) // all states
	binary.BigEndian.PutUint16(req[24:], uint16(local.Port))
	binary.BigEndian.PutUint16(req[26:], uint16(remote.Port))
	copy(req[28:], a)
	copy(req[44:], b)
	ne.PutUint32(req[64:], 0xffffffff) // any cookie
	ne.PutUint32(req[68:], 0xffffffff)
	if err := syscall.Sendto(d.fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return sock{}, err
	}
	buf := make([]byte, 8<<10)
	for {
		n, _, err := syscall.Recvfrom(d.fd, buf, 0)
		if err != nil {
			return sock{}, err
		}
		if n < 20 || ne.Uint32(buf[8:]) != d.seq {
			continue
		}
		if ne.Uint16(buf[4:]) == syscall.NLMSG_ERROR {
			if e := syscall.Errno(-int32(ne.Uint32(buf[16:]))); e != syscall.ENOENT {
				return sock{}, e
			}
			return sock{}, nil
		}
		m := buf[16:n]
		if len(m) < 72 {
			return sock{}, errors.New("a short answer of sock_diag")
		}
		const listening = 10
		if m[1] == listening {
			return sock{}, nil // the kernel falls back to the listener
		}
		return sock{
			found: true, state: int(m[1]),
			rx: int64(ne.Uint32(m[56:])), tx: int64(ne.Uint32(m[60:])),
			owned: ne.Uint32(m[68:]) != 0,
		}, nil
	}
}

// peer returns the state of the proxy's end of this connection.
func (l *link) peer() (sock, error) {
	d, err := kernel()
	if err != nil {
		return sock{}, err
	}
	return d.ask(l.raw.RemoteAddr().(*net.TCPAddr), l.raw.LocalAddr().(*net.TCPAddr))
}
