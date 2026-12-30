package proxy

import (
	"net"
	"sync/atomic"
	"time"
)

// readStop ends reads that another goroutine makes. Each side writes first and
// looks second, so a read that replaces the deadline of stop notices the flag.
type readStop struct{ flag atomic.Bool }

func (s *readStop) stopped() bool { return s.flag.Load() }

func (s *readStop) arm(conn net.Conn, until time.Time) bool {
	if s.stopped() {
		return false
	}
	_ = conn.SetReadDeadline(until)
	return !s.stopped()
}

func (s *readStop) stop(at time.Time, conns ...net.Conn) {
	s.flag.Store(true)
	for _, conn := range conns {
		_ = conn.SetReadDeadline(at)
	}
}

func (s *readStop) resume(conn net.Conn) {
	s.flag.Store(false)
	_ = conn.SetReadDeadline(time.Time{})
}
