package proxy

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	spliceBodySize = 512 << 10

	leastSendRoom = 64 << 10
	quickPart     = 256 << 10
	quickTake     = 100 * time.Millisecond
	slowTake      = 400 * time.Millisecond
)

// sendRoom bounds what the socket of a slow client holds of a large answer.
type sendRoom struct {
	conn    *net.TCPConn
	started bool
	bound   bool
	part    int
	took    time.Duration
}

func newSendRoom(client net.Conn) *sendRoom {
	conn, _ := transportOf(client).(*net.TCPConn)
	return &sendRoom{conn: conn}
}

func (r *sendRoom) size() int {
	if r != nil && r.bound {
		return 2 * leastSendRoom
	}
	return spliceBodySize
}

func (r *sendRoom) partSize() int {
	if r.started && !r.bound {
		return spliceBodySize
	}
	return quickPart
}

func (r *sendRoom) wrote(n int, in time.Duration) {
	if r == nil || r.conn == nil {
		return
	}
	r.part += n
	r.took += in
	if r.part < r.partSize() {
		return
	}
	switch {
	case !r.started:
		r.limit(unsentBytes(r.conn) > leastSendRoom)
	case r.took > slowTake:
		r.limit(true)
	case r.took < quickTake:
		r.limit(false)
	}
	r.started, r.part, r.took = true, 0, 0
}

func (r *sendRoom) limit(bound bool) {
	if r.bound != bound {
		r.bound = bound
		limitUnsent(r.conn, bound)
	}
}

func limitUnsent(conn *net.TCPConn, bound bool) {
	unsent := int32(-1) // no limit
	if bound {
		unsent = leastSendRoom
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = socketOption(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, unsent) // the answer arrives without it
	})
}

func unsentBytes(conn *net.TCPConn) (n int) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0
	}
	_ = raw.Control(func(fd uintptr) {
		n, _ = unix.IoctlGetInt(int(fd), unix.SIOCOUTQNSD) // 0 if the kernel does not tell
	})
	return n
}

type roomWriter struct {
	net.Conn
	room *sendRoom
}

func (w roomWriter) Write(p []byte) (int, error) {
	start := time.Now()
	n, err := w.Conn.Write(p)
	w.room.wrote(n, time.Since(start))
	return n, err
}

func boundWrites(client net.Conn) (bounded net.Conn, lift func()) {
	room := newSendRoom(client)
	return roomWriter{client, room}, func() { room.limit(false) }
}
