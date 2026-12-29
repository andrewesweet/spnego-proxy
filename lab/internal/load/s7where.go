package load

import (
	"net"
	"sync/atomic"
	"syscall"
	"unsafe"
)

type S7Where struct {
	Waiting    int `json:"waiting"`
	Idle       int `json:"idle"`
	Unsent     int `json:"unsent"`
	Unanswered int `json:"unanswered"`
	Unread     int `json:"unread"`
}

const (
	s7Idle int32 = iota
	s7Unsent
	s7Sent
)

type s7Place struct {
	state atomic.Int32
	conn  atomic.Pointer[net.TCPConn]
}

func (q *s7Queue) length() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return int(q.tail - q.head)
}

func s7Look(q *s7Queue, stats []s7WorkerStat) S7Where {
	w := S7Where{Waiting: q.length()}
	for i := range stats {
		switch place := &stats[i].place; place.state.Load() {
		case s7Idle:
			w.Idle++
		case s7Unsent:
			w.Unsent++
		default:
			if unreadOctets(place.conn.Load()) > 0 {
				w.Unread++
			} else {
				w.Unanswered++
			}
		}
	}
	return w
}

func unreadOctets(c *net.TCPConn) (n int32) {
	if c == nil {
		return 0
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	_ = raw.Control(func(fd uintptr) {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCINQ, uintptr(unsafe.Pointer(&n))); errno != 0 {
			n = 0
		}
	})
	return n
}
