package proxy

import (
	"net"
	"sync"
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
	lookAgain     = 500 * time.Millisecond

	farServer = 5 * time.Millisecond
)

// sendRoom bounds what the sockets on both sides hold of a large answer to a
// slow client. The receive buffer of the server connection cannot shrink again,
// so it may grow only once the client proves quick. A client that sends may read
// nothing until its bytes have gone, and the proxy takes them only after the
// answer. So such a client has no bound.
type sendRoom struct {
	conn    *net.TCPConn
	wroteAt time.Time
	started bool
	part    int
	took    time.Duration

	mu     sync.Mutex
	server *responseConn
	held   bool
	bound  bool
	before int // the socket's own limit
	look   *time.Timer
}

func newSendRoom(client net.Conn, server *responseConn) *sendRoom {
	conn, _ := transportOf(client).(*net.TCPConn)
	r := &sendRoom{conn: conn, server: server}
	r.hold(conn != nil && !server.mayGrow)
	return r
}

func (r *sendRoom) end() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.set(false)
	r.hold(false)
}

func (r *sendRoom) hold(held bool) {
	if r.held == held {
		return
	}
	r.held = held
	conn, ok := transportOf(r.server.Conn).(*net.TCPConn)
	if !ok {
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	var lock int32
	if held {
		lock = unix.SOCK_RCVBUF_LOCK
	}
	_ = raw.Control(func(fd uintptr) {
		_ = socketOption(int(fd), syscall.SOL_SOCKET, unix.SO_BUF_LOCK, lock) // Linux before 5.14 lets it grow
	})
}

func (r *sendRoom) size() int {
	if r != nil && r.isBound() {
		return 2 * leastSendRoom
	}
	return spliceBodySize
}

func (r *sendRoom) isBound() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bound
}

func (r *sendRoom) partSize() int {
	if r.started && !r.isBound() {
		return spliceBodySize
	}
	return quickPart
}

func (r *sendRoom) wrote(n int, start time.Time) {
	if r == nil || r.conn == nil {
		return
	}
	if !r.started && !r.wroteAt.IsZero() && start.Sub(r.wroteAt) > farServer {
		r.mu.Lock()
		r.letGrow()
		r.mu.Unlock()
	}
	r.wroteAt = time.Now()
	r.part += n
	r.took += r.wroteAt.Sub(start)
	if r.part < r.partSize() {
		return
	}
	switch {
	case !r.started:
		r.limit(queued(r.conn, unix.SIOCOUTQNSD) > leastSendRoom)
	case r.took > slowTake:
		r.limit(true)
	case r.took < quickTake:
		r.limit(false)
	}
	r.started, r.part, r.took = true, 0, 0
}

func (r *sendRoom) letGrow() {
	r.server.mayGrow = true
	r.hold(false)
}

func (r *sendRoom) limit(bound bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.set(bound && queued(r.conn, unix.SIOCINQ) == 0)
	if r.bound {
		r.hold(true)
	} else {
		r.letGrow()
	}
}

func (r *sendRoom) lookForInput() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.bound {
		return
	}
	if queued(r.conn, unix.SIOCINQ) > 0 {
		r.set(false)
		r.letGrow()
		return
	}
	r.look.Reset(lookAgain)
}

func (r *sendRoom) set(bound bool) {
	if r.bound == bound {
		return
	}
	r.bound = bound
	if bound {
		r.look = time.AfterFunc(lookAgain, r.lookForInput)
	} else {
		r.look.Stop()
	}
	raw, err := r.conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		unsent := r.before
		if bound {
			r.before, _ = unix.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT)
			unsent = leastSendRoom
		}
		_ = socketOption(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, int32(unsent)) //nolint:gosec // the kernel gave it with 32 bits
	})
}

func queued(conn *net.TCPConn, which uint) (n int) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0
	}
	_ = raw.Control(func(fd uintptr) {
		n, _ = unix.IoctlGetInt(int(fd), which) // 0 if the kernel does not tell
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
	w.room.wrote(n, start)
	return n, err
}

func (w roomWriter) writeParts(parts net.Buffers) (int64, error) {
	start := time.Now()
	n, err := writeParts(w.Conn, parts)
	w.room.wrote(int(n), start)
	return n, err
}

func boundWrites(client net.Conn, room *sendRoom) net.Conn { return roomWriter{client, room} }
