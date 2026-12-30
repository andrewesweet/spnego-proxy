package proxy

import (
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	leastSendRoom = 64 << 10
	quickPart     = 256 << 10
	quickTake     = 100 * time.Millisecond
	slowTake      = 400 * time.Millisecond
	lookAgain     = 500 * time.Millisecond
	longestPause  = 8 * time.Second
)

// sendRoom bounds what the socket of a slow client holds of a large answer. A
// nil sendRoom sets no bound.
type sendRoom struct {
	conn    *net.TCPConn
	patient func() bool
	started bool
	part    int
	took    time.Duration

	mu     sync.Mutex
	bound  bool
	before int // the socket's own limit
	look   *time.Timer
	pause  time.Duration // the longest one with the bound
	taken  uint64
	tookAt time.Time
}

func newSendRoom(client net.Conn, length int64, server *responseConn) *sendRoom {
	conn, ok := client.(*net.TCPConn)
	if !ok || length >= 0 && length < quickPart {
		return nil
	}
	pause := longestPause
	if server.timeout > 0 {
		pause = min(pause, server.timeout/3) // the other answer must come before it
	}
	return &sendRoom{conn: conn, patient: server.patient, pause: pause, tookAt: time.Now()}
}

func (r *sendRoom) bounded() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bound
}

func (r *sendRoom) size() int {
	if r != nil && r.bounded() {
		return 2 * leastSendRoom
	}
	return splicePipeSize
}

func (r *sendRoom) partSize() int {
	if r.started && !r.bounded() {
		return splicePipeSize
	}
	return quickPart
}

func (r *sendRoom) wrote(n int, in time.Duration) {
	if r == nil {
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
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.bound == bound || bound && r.mustNotWait() {
		return
	}
	if !bound {
		r.lift()
		return
	}
	before, err := changeUnsentLimit(r.conn, leastSendRoom)
	if err != nil {
		return // the answer arrives without it
	}
	r.bound, r.before = true, before
	r.look = time.AfterFunc(min(lookAgain, r.pause), r.lookAtClient)
}

func (r *sendRoom) lift() {
	r.bound = false
	r.look.Stop()
	_, _ = changeUnsentLimit(r.conn, r.before)
}

func changeUnsentLimit(conn *net.TCPConn, to int) (before int, err error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	if cerr := raw.Control(func(fd uintptr) {
		if before, err = unix.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT); err == nil {
			err = unix.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, to)
		}
	}); cerr != nil {
		err = cerr
	}
	return before, err
}

// A client that takes nothing may wait for something else first: for the end of
// its own next request, or for an answer that the server gives on another
// connection after this one. The write that waits here goes on without the limit.
func (r *sendRoom) clientWaits() bool {
	sends, taken := lookAtSocket(r.conn)
	if taken != r.taken {
		r.taken, r.tookAt = taken, time.Now()
	}
	return sends || time.Since(r.tookAt) >= r.pause
}

// An answer that waits for its client keeps its place, and a stopping proxy cuts it.
func (r *sendRoom) mustNotWait() bool {
	return r.patient != nil && !r.patient() || r.clientWaits()
}

func (r *sendRoom) lookAtClient() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.bound {
		return
	}
	if r.mustNotWait() {
		r.lift()
		return
	}
	r.look.Reset(min(lookAgain, r.pause))
}

func lookAtSocket(conn *net.TCPConn) (sends bool, taken uint64) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false, 0
	}
	_ = raw.Control(func(fd uintptr) {
		// SIOCINQ counts nothing behind an urgent byte, and to peek would consume a reset.
		set := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLRDHUP}} //nolint:gosec // file descriptors are signed ints
		_, _ = unix.Poll(set[:], 0)
		sends = set[0].Revents == unix.POLLIN
		if info, err := unix.GetsockoptTCPInfo(int(fd), syscall.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			taken = info.Bytes_acked
		}
	})
	return sends, taken
}

func unsentBytes(conn *net.TCPConn) (n uint32) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0
	}
	_ = raw.Control(func(fd uintptr) {
		n, _ = unix.IoctlGetUint32(int(fd), unix.SIOCOUTQNSD) // 0 if the kernel does not tell
	})
	return n
}

type roomWriter struct {
	net.Conn
	room *sendRoom
}

func boundWrites(client net.Conn, room *sendRoom) net.Conn {
	if room == nil {
		return client
	}
	return roomWriter{client, room}
}

func (w roomWriter) Write(p []byte) (int, error) {
	start := time.Now()
	n, err := w.Conn.Write(p)
	w.room.wrote(n, time.Since(start))
	return n, err
}

// net.Buffers makes one call only for a connection of package net itself.
func writeParts(client net.Conn, parts net.Buffers) (int64, error) {
	w, ok := client.(roomWriter)
	if !ok {
		return parts.WriteTo(client)
	}
	start := time.Now()
	n, err := parts.WriteTo(w.Conn)
	w.room.wrote(int(n), time.Since(start))
	return n, err
}
