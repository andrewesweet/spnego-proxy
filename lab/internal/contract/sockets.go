package contract

import (
	"encoding/binary"
	"errors"
	"sync"
	"syscall"
)

const (
	tcpEstablished = 1
	tcpCloseWait   = 8
	tcpListen      = 10
)

// tcpRow is what the kernel says about one socket.
type tcpRow struct {
	state   int
	timer   byte   // idiag_timer on an established socket
	expires uint32 // milliseconds until that timer fires
	tx, rx  int64  // bytes that are not acknowledged, and bytes that nobody has read
	acked   int64  // bytes that the peer has ever acknowledged, and the SYN of a socket that dialled
	got     int64  // bytes that ever came in
}

// tcpRows returns the sockets between two ports of 127.0.0.1: the one at the port
// here, and its peer. One that the kernel does not have any more is nil.
func tcpRows(here, there int) (own, peer *tcpRow, err error) {
	if own, err = steadySocket(here, there); err != nil {
		return nil, nil, err
	}
	peer, err = steadySocket(there, here)
	return own, peer, err
}

// steadySocket returns counts of one socket that belong together. The kernel
// reads the state first, then the queues, then the totals, and segments can
// arrive in between. So the totals must be the same before and after, and the
// state too. While bytes keep moving the last answer has to do.
func steadySocket(local, remote int) (*tcpRow, error) {
	var first, second *tcpRow
	for range 8 {
		row, err := tcpSocket(local, remote)
		if row == nil || err != nil {
			return nil, err
		}
		if first != nil && first.acked == second.acked && first.got == second.got && second.state == row.state {
			return second, nil
		}
		first, second = second, row
	}
	return second, nil
}

var sockDiag = sync.OnceValues(func() (int, error) {
	const netlinkSockDiag = 4
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, netlinkSockDiag)
	if err != nil {
		return 0, err
	}
	return fd, syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 1})
})

var sockDiagUse struct {
	sync.Mutex
	seq uint32
}

// tcpSocket asks for one socket by sock_diag(7). /proc/net/tcp has the same
// counts, but on a busy machine it takes too long to read for a time to be
// measured with it.
func tcpSocket(local, remote int) (*tcpRow, error) {
	fd, err := sockDiag()
	if err != nil {
		return nil, notMeasured("sock_diag: %w", err)
	}
	sockDiagUse.Lock()
	defer sockDiagUse.Unlock()
	sockDiagUse.seq++
	const (
		byFamily = 20      // SOCK_DIAG_BY_FAMILY
		length   = 16 + 56 // the header, and struct inet_diag_req_v2
	)
	req, order := make([]byte, length), binary.NativeEndian
	order.PutUint32(req[0:], length)
	order.PutUint16(req[4:], byFamily)
	order.PutUint16(req[6:], syscall.NLM_F_REQUEST)
	order.PutUint32(req[8:], sockDiagUse.seq)
	req[16], req[17] = syscall.AF_INET, syscall.IPPROTO_TCP
	req[18] = 1 << 1                      // with INET_DIAG_INFO, the struct tcp_info
	order.PutUint32(req[20:], 0xffffffff) // in every state
	binary.BigEndian.PutUint16(req[24:], uint16(local))
	binary.BigEndian.PutUint16(req[26:], uint16(remote))
	copy(req[28:], []byte{127, 0, 0, 1})
	copy(req[44:], []byte{127, 0, 0, 1})
	order.PutUint32(req[64:], 0xffffffff) // with any cookie
	order.PutUint32(req[68:], 0xffffffff)
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, notMeasured("sock_diag: %w", err)
	}
	buf := make([]byte, 4096)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, notMeasured("sock_diag: %w", err)
		}
		if n < 20 || order.Uint32(buf[8:]) != sockDiagUse.seq {
			continue // it belongs to a question that got no answer in time
		}
		if order.Uint16(buf[4:]) == syscall.NLMSG_ERROR {
			if e := syscall.Errno(-int32(order.Uint32(buf[16:]))); e != syscall.ENOENT {
				return nil, notMeasured("sock_diag: %w", e)
			}
			return nil, nil
		}
		if n < 16+72 {
			return nil, notMeasured("sock_diag: an answer of %d bytes", n)
		}
		m := buf[16:n] // struct inet_diag_msg
		if m[1] == tcpListen {
			return nil, nil // there is no such connection, so the kernel names the listener
		}
		row := &tcpRow{state: int(m[1]), timer: m[2], expires: order.Uint32(m[52:]), rx: int64(order.Uint32(m[56:])), tx: int64(order.Uint32(m[60:]))}
		for a := m[72:]; len(a) >= 4; { // struct rtattr
			size, kind := int(order.Uint16(a)), order.Uint16(a[2:])
			if size < 4 || size > len(a) {
				break
			}
			if kind == 2 && size >= 4+136 {
				row.acked, row.got = int64(order.Uint64(a[4+120:])), int64(order.Uint64(a[4+128:]))
				return row, nil
			}
			a = a[min((size+3)&^3, len(a)):]
		}
		if row.state == 6 || row.state == 12 { // TIME_WAIT and NEW_SYN_RECV have no tcp_info
			return row, nil
		}
		return nil, notMeasured("sock_diag: an answer without tcp_info")
	}
}
