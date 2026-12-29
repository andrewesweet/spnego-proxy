package trace

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"syscall"
)

type sock struct {
	found    bool
	counters bool
	state    int
	tx, rx   int64
	owned    bool

	received int64
	written  int64
}

// An unaccepted queued socket has no owner in the kernel but is still open.
func (s sock) gone() bool {
	const established, synReceived, closeWait = 1, 3, 8
	open := s.found && (s.state == established || s.state == synReceived || s.state == closeWait)
	return !s.owned && !open
}

// diag asks the kernel about one socket by netlink (sock_diag(7)); /proc/net/tcp walks the whole table.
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

func (d *diag) ask(local, remote *net.TCPAddr) (sock, error) {
	const (
		byFamily = 20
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
	req[16], req[17], req[18] = syscall.AF_INET, syscall.IPPROTO_TCP, 1<<(info-1)
	ne.PutUint32(req[20:], 0xffffffff)
	binary.BigEndian.PutUint16(req[24:], uint16(local.Port))
	binary.BigEndian.PutUint16(req[26:], uint16(remote.Port))
	copy(req[28:], a)
	copy(req[44:], b)
	ne.PutUint32(req[64:], 0xffffffff)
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
		return decodeDiag(buf[16:n])
	}
}

const info = 2

func decodeDiag(m []byte) (sock, error) {
	ne := binary.NativeEndian
	if len(m) < 72 {
		return sock{}, errors.New("a short answer of sock_diag")
	}
	const listening = 10
	if m[1] == listening {
		return sock{}, nil // the kernel falls back to the listener
	}
	out := sock{found: true, state: int(m[1]), owned: ne.Uint32(m[68:]) != 0}
	for at := m[72:]; len(at) >= 4; {
		size, kind := int(ne.Uint16(at)), ne.Uint16(at[2:])
		if size < 4 || size > len(at) {
			break
		}
		if t := at[4:size]; kind == info && len(t) > 0 {
			// Linux fills idiag_state and the queues before tcp_get_info. tcp_disconnect
			// clears the byte counters and advances write_seq but not snd_nxt, so the
			// unsent bytes are fictitious.
			const tcpClose = 7
			if t[0] == tcpClose {
				out.state = tcpClose
				return out, nil
			}
			if len(t) < 216 { // struct tcp_info as of Linux 4.19
				return out, nil
			}
			notSent, sent, again := ne.Uint32(t[144:]), ne.Uint64(t[200:]), ne.Uint64(t[208:])
			// Linux can sample tcpi_state before locking the socket; a live socket
			// with a queued first write still has the handshake segments.
			if notSent > 0 && sent == 0 && ne.Uint32(t[136:]) == 0 && ne.Uint32(t[140:]) == 0 {
				return out, nil
			}
			out.counters = true
			out.rx = int64(ne.Uint32(m[56:]))
			out.tx = int64(ne.Uint32(m[60:]))
			out.received = int64(ne.Uint64(t[128:]))
			out.written = int64(sent) - int64(again) + int64(notSent)
			return out, nil
		}
		at = at[min((size+3)&^3, len(at)):]
	}
	return out, nil
}

func (l *link) peer() (sock, error) {
	d, err := kernel()
	if err != nil {
		return sock{}, err
	}
	return d.ask(l.raw.RemoteAddr().(*net.TCPAddr), l.raw.LocalAddr().(*net.TCPAddr))
}
