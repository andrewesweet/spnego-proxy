package load

import (
	"net"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// S7Where says where the arrivals of an overload are at the end of a step.
// Idle, Unsent, Unanswered and Unread add up to the connections.
type S7Where struct {
	Waiting    int `json:"waiting"`    // in the queue, for a free connection
	Idle       int `json:"idle"`       // connections without a request
	Unsent     int `json:"unsent"`     // requests with a connection, not yet written
	Unanswered int `json:"unanswered"` // written, and no octet of the answer is here
	Unread     int `json:"unread"`     // the answer is in the kernel, and the generator has not read it
}

const (
	s7Idle int32 = iota
	s7Unsent
	s7Sent
)

// s7Place is what one worker shows of itself while it runs.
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

// unreadOctets is what the kernel holds for the reader of c, or 0 if c is closed.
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
