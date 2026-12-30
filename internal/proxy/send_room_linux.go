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

	lookAgain = 500 * time.Millisecond
	standsFor = 8 * time.Second

	farServer = 5 * time.Millisecond
)

// sendRoom bounds what the sockets on both sides hold of a large answer to a
// slow client. The receive buffer of the server connection cannot shrink again,
// so it may grow only once the client proves quick. A client that sends may read
// nothing until its bytes have gone, and the proxy takes them only after the
// answer. So such a client has no bound. Nor has one that has stopped to read:
// it may wait for another answer, which the server sends only once it has
// written this one, and which has a time limit of its own.
//
// A bound also keeps the client's place longer, and a stopping proxy cuts what
// has not reached the sockets. So there is none once half of the places are
// taken, which leaves time for a final drain before the last one goes, and none
// while the proxy stops.
type sendRoom struct {
	conn    *net.TCPConn
	wroteAt time.Time
	started bool
	part    int
	took    time.Duration

	mu     sync.Mutex
	server *responseConn
	source *net.TCPConn
	held   bool
	locks  int // of the source without the hold
	bound  bool
	never  bool
	places sessionSlots
	before int // the socket's own limit
	look   *time.Timer
	taken  uint64
	since  time.Time

	patience time.Duration
}

func newSendRoom(client net.Conn, server *responseConn) *sendRoom {
	conn, _ := transportOf(client).(*net.TCPConn)
	r := &sendRoom{conn: conn, server: server, patience: standsFor}
	// Later transportOf would change the deadline of a read that waits.
	r.source, _ = transportOf(server.Conn).(*net.TCPConn)
	if server.timeout > 0 {
		r.patience = min(standsFor, server.timeout/3)
	}
	stops := false
	if s := server.session; s != nil {
		r.places = s.cfg.places
		s.setRoom(r)
		stops = s.ctx.Err() != nil // only after setRoom, or the end of ctx could pass between
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.never = r.never || stops
	r.change(false, conn != nil && !server.mayGrow && !r.never && !r.places.crowded())
	return r
}

func (s *ClientSession) setRoom(r *sendRoom) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.room = r
}

func (r *sendRoom) end() {
	if s := r.server.session; s != nil {
		s.setRoom(nil)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.change(false, false)
}

func (r *sendRoom) change(bound, held bool) {
	r.set(bound)
	r.hold(held)
	switch {
	case !bound && !held:
		if r.look != nil {
			r.look.Stop()
			r.look = nil
		}
	case r.look == nil:
		r.taken, _ = progress(r.conn)
		r.since = time.Now()
		r.look = time.AfterFunc(r.untilLook(), r.lookAtClient)
	}
}

func (r *sendRoom) hold(held bool) {
	if r.held == held || r.source == nil {
		return
	}
	r.held = held
	onSocket(r.source, func(fd uintptr) {
		locks := r.locks
		if held {
			r.locks, _ = unix.GetsockoptInt(int(fd), syscall.SOL_SOCKET, unix.SO_BUF_LOCK)
			locks = r.locks | unix.SOCK_RCVBUF_LOCK
		}
		_ = socketOption(int(fd), syscall.SOL_SOCKET, unix.SO_BUF_LOCK, int32(locks)) //nolint:gosec // two flags. Linux before 5.14 lets the buffer grow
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
		r.limit(unsentBytes(r.conn) > leastSendRoom)
	case r.took > slowTake:
		r.limit(true)
	case r.took < quickTake:
		r.limit(false)
	}
	r.started, r.part, r.took = true, 0, 0
}

func (r *sendRoom) letGrow() {
	r.server.mayGrow = true
	r.change(false, false)
}

func (r *sendRoom) letGo() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.never = true
	r.letGrow()
}

func (r *sendRoom) limit(bound bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if bound && !r.never && !r.places.crowded() && !hasSent(r.conn) {
		r.change(true, true)
	} else {
		r.letGrow()
	}
}

func (r *sendRoom) lookAtClient() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.look == nil {
		return
	}
	if hasSent(r.conn) || r.places.crowded() || r.stands() {
		r.never = true
		r.letGrow()
		return
	}
	r.look.Reset(r.untilLook())
}

func (r *sendRoom) stands() bool {
	taken, waiting := progress(r.conn)
	if !waiting || taken != r.taken {
		r.taken, r.since = taken, time.Now()
	}
	return time.Since(r.since) >= r.patience
}

func (r *sendRoom) untilLook() time.Duration { return min(lookAgain, r.patience/4) }

func (r *sendRoom) set(bound bool) {
	if r.bound == bound {
		return
	}
	r.bound = bound
	onSocket(r.conn, func(fd uintptr) {
		unsent := r.before
		if bound {
			r.before, _ = unix.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT)
			unsent = leastSendRoom
		}
		_ = socketOption(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, int32(unsent)) //nolint:gosec // the kernel gave it with 32 bits
	})
}

func unsentBytes(conn *net.TCPConn) (n int) {
	onSocket(conn, func(fd uintptr) { n, _ = unix.IoctlGetInt(int(fd), unix.SIOCOUTQNSD) }) // 0 if the kernel does not tell
	return n
}

// The kernel counts waiting bytes only up to an urgent one. A look at the next
// byte passes over it.
func hasSent(conn *net.TCPConn) (sent bool) {
	onSocket(conn, func(fd uintptr) {
		var next [1]byte
		n, _ := socketPeek(fd, next[:])
		sent = n > 0
	})
	return sent
}

func progress(conn *net.TCPConn) (taken uint64, waiting bool) {
	waiting = true // also if the kernel does not tell, so that no bound stands for ever
	onSocket(conn, func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), syscall.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			taken, waiting = info.Bytes_acked, info.Unacked > 0 || info.Notsent_bytes > 0
		}
	})
	return taken, waiting
}

func onSocket(conn *net.TCPConn, call func(fd uintptr)) {
	if raw, err := conn.SyscallConn(); err == nil {
		_ = raw.Control(call)
	}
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
