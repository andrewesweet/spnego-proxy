package contract

import (
	"encoding/binary"
	"errors"
	"sync"
	"syscall"
)

const (
	tcpEstablished = 1
	tcpFinWait1    = 4
	tcpFinWait2    = 5
	tcpTimeWait    = 6
	tcpCloseWait   = 8
	tcpListen      = 10
	tcpClosing     = 11
)

type tcpRow struct {
	state   int
	timer   byte   // idiag_timer on an established socket.
	expires uint32 // Milliseconds until that timer fires.
	tx, rx  int64  // Unacknowledged bytes, and bytes nobody has read.
	acked   int64  // Bytes the peer has ever acknowledged, plus the SYN of a dialling socket.
	got     int64  // Bytes that ever came in.
}

func tcpRows(here, there int) (own, peer *tcpRow, err error) {
	if own, err = steadySocket(here, there); err != nil {
		return nil, nil, err
	}
	peer, err = steadySocket(there, here)
	return own, peer, err
}

// The kernel reads state, queues and totals separately, so segments can arrive in between.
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
		length   = 16 + 56 // Header plus struct inet_diag_req_v2.
	)
	req, order := make([]byte, length), binary.NativeEndian
	order.PutUint32(req[0:], length)
	order.PutUint16(req[4:], byFamily)
	order.PutUint16(req[6:], syscall.NLM_F_REQUEST)
	order.PutUint32(req[8:], sockDiagUse.seq)
	req[16], req[17] = syscall.AF_INET, syscall.IPPROTO_TCP
	req[18] = 1 << 1                      // INET_DIAG_INFO requests struct tcp_info.
	order.PutUint32(req[20:], 0xffffffff) // Any state.
	binary.BigEndian.PutUint16(req[24:], uint16(local))
	binary.BigEndian.PutUint16(req[26:], uint16(remote))
	copy(req[28:], []byte{127, 0, 0, 1})
	copy(req[44:], []byte{127, 0, 0, 1})
	order.PutUint32(req[64:], 0xffffffff) // Any cookie.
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
			continue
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
			// If no such connection exists, the kernel names the listener.
			return nil, nil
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
		if row.state == 6 || row.state == 12 {
			// TIME_WAIT and NEW_SYN_RECV have no tcp_info.
			return row, nil
		}
		return nil, notMeasured("sock_diag: an answer without tcp_info")
	}
}
