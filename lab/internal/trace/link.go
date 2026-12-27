package trace

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// link is one socket of the lab. All its writes run in one goroutine, in
// order, so that a side can be blocked in a write while the scenario goes on.
type link struct {
	raw  *net.TCPConn
	conn net.Conn // raw, or TLS over it

	jobs    chan func()
	pending atomic.Int32 // jobs that are queued or run
	closed  atomic.Bool

	mu     sync.Mutex
	cond   *sync.Cond
	paused bool

	writes atomic.Int32 // writes that run now
	broken atomic.Bool  // a write has failed

	accepted atomic.Int64 // bytes that the kernel took from the lab
	read     atomic.Int64 // bytes that the lab has read

	born    time.Time
	written atomic.Int64 // bytes that the proxy was seen to have written
}

// segment is the largest TCP segment on the lab's connections, as on Ethernet.
// With the 64 KiB of the loopback device a receiver with small buffers does not
// announce its new room, and the sender only finds out by a slow timer.
const segment = 1460

// control prepares a socket of the lab. A small one fills up soon.
func control(small bool) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var bad error
		err := c.Control(func(fd uintptr) {
			bad = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, segment)
			if small {
				bad = errors.Join(bad, syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 32<<10),
					syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 64<<10))
			}
		})
		return errors.Join(err, bad)
	}
}

func listen(small bool) (net.Listener, error) {
	lc := net.ListenConfig{Control: control(small)}
	return lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
}

// eofConn remembers that the stream below TLS has ended. crypto/tls reports a
// FIN without close_notify at the end of a record as a proper end.
type eofConn struct {
	net.Conn
	eof atomic.Bool
}

func (c *eofConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.EOF) {
		c.eof.Store(true)
	}
	return n, err
}

func bareEnd(c net.Conn) bool {
	tc, ok := c.(*tls.Conn)
	if !ok {
		return false
	}
	e, ok := tc.NetConn().(*eofConn)
	return ok && e.eof.Load()
}

func newLink(raw *net.TCPConn, conn net.Conn) *link {
	l := &link{raw: raw, conn: conn, jobs: make(chan func(), 256), born: time.Now()}
	l.cond = sync.NewCond(&l.mu)
	go func() {
		for job := range l.jobs {
			job()
			l.pending.Add(-1)
		}
	}()
	return l
}

func (l *link) tls() bool { return l.conn != net.Conn(l.raw) }

// do queues a job behind the writes that are waiting.
func (l *link) do(job func()) {
	defer func() { _ = recover() }() // the queue is closed: the exchange is over
	l.pending.Add(1)
	l.jobs <- job
}

// write hands buf to the kernel. It counts every partial write, so a probe can
// tell how much was taken while the write is still blocked.
func (l *link) write(buf []byte) error {
	l.writes.Add(1)
	defer l.writes.Add(-1)
	err := l.put(buf)
	if err != nil {
		l.broken.Store(true)
	}
	return err
}

// lost reports whether the end that a read has just seen was a reset. The
// kernel reports a reset once. If a write gets the report, the read after it
// looks like a proper end.
func (l *link) lost() bool {
	for start := time.Now(); l.writes.Load() > 0 && time.Since(start) < 5*time.Millisecond; {
		time.Sleep(50 * time.Microsecond)
	}
	return l.broken.Load()
}

func (l *link) put(buf []byte) error {
	if l.tls() {
		_, err := l.conn.Write(buf)
		return err
	}
	sc, err := l.raw.SyscallConn()
	if err != nil {
		return err
	}
	var werr error
	err = sc.Write(func(fd uintptr) bool {
		for len(buf) > 0 {
			n, e := syscall.Write(int(fd), buf)
			if n > 0 {
				l.accepted.Add(int64(n))
				buf = buf[n:]
				continue
			}
			if e == syscall.EINTR {
				continue
			}
			if e == syscall.EAGAIN {
				return false
			}
			werr = e
			return true
		}
		return true
	})
	return errors.Join(err, werr)
}

func (l *link) pause(on bool) {
	l.mu.Lock()
	l.paused = on
	l.mu.Unlock()
	l.cond.Broadcast()
}

func (l *link) stopped() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.paused
}

// readLoop reads until the stream ends. It returns how it ended: "end",
// "reset", or "" when the lab closed the socket itself.
func (l *link) readLoop(got func([]byte)) (kind, detail string) {
	buf := make([]byte, 64<<10)
	for {
		l.mu.Lock()
		for l.paused && !l.closed.Load() {
			l.cond.Wait()
		}
		l.mu.Unlock()
		n, err := l.conn.Read(buf)
		if n > 0 {
			l.read.Add(int64(n))
			got(buf[:n])
		}
		switch {
		case err == nil:
		case l.closed.Load() || errors.Is(err, net.ErrClosed):
			return "", ""
		case errors.Is(err, io.EOF) && bareEnd(l.conn):
			return EvReset, errText(io.ErrUnexpectedEOF)
		case errors.Is(err, io.EOF) && l.lost():
			return EvReset, "reported to a write"
		case errors.Is(err, io.EOF):
			return EvEnd, ""
		default:
			return EvReset, errText(err)
		}
	}
}

func errText(err error) string {
	switch {
	case errors.Is(err, syscall.ECONNRESET):
		return ""
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "FIN without close_notify"
	}
	return err.Error()
}

// endWrite ends the sending: FIN, or close_notify on a TLS link.
func (l *link) endWrite() {
	if tc, ok := l.conn.(*tls.Conn); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = l.raw.CloseWrite()
}

// reset closes the socket with a RST.
func (l *link) reset() {
	if l.closed.Swap(true) {
		return
	}
	_ = l.raw.SetLinger(0)
	_ = l.raw.Close()
	l.cond.Broadcast()
}

// close ends the socket and its writer after an exchange.
func (l *link) close() {
	if !l.closed.Swap(true) {
		_ = l.raw.Close()
	}
	l.cond.Broadcast()
	defer func() { _ = recover() }()
	close(l.jobs)
}

const (
	tiocinq  = 0x541b
	tiocoutq = 0x5411
)

// queued returns the bytes that wait in the lab's own socket: unread, and not
// yet acknowledged by the proxy's kernel.
func (l *link) queued() (in, out int64) {
	sc, err := l.raw.SyscallConn()
	if err != nil {
		return 0, 0
	}
	_ = sc.Control(func(fd uintptr) {
		var v int32
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, tiocinq, uintptr(unsafe.Pointer(&v))); e == 0 {
			in = int64(v)
		}
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, tiocoutq, uintptr(unsafe.Pointer(&v))); e == 0 {
			out = int64(v)
		}
	})
	return in, out
}

// arrived returns the bytes that the lab's TCP has received on this connection.
// It works after a reset too, as long as the socket is not closed.
func (l *link) arrived() (int64, bool) {
	sc, err := l.raw.SyscallConn()
	if err != nil {
		return 0, false
	}
	var info [232]byte
	size := uint32(len(info))
	ok := false
	_ = sc.Control(func(fd uintptr) {
		_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_INFO,
			uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&size)), 0)
		ok = e == 0 && size >= 136
	})
	return int64(binary.NativeEndian.Uint64(info[128:])), ok
}

// stalls watches how late the lab's own goroutines run.
type stalls struct {
	mu   sync.Mutex
	gaps [][2]time.Time
	stop chan struct{}
}

func watchStalls() *stalls {
	s := &stalls{stop: make(chan struct{})}
	go func() {
		last := time.Now()
		for {
			select {
			case <-s.stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			now := time.Now()
			if now.Sub(last) > 50*time.Millisecond {
				s.mu.Lock()
				s.gaps = append(s.gaps, [2]time.Time{last, now})
				s.mu.Unlock()
			}
			last = now
		}
	}()
	return s
}

// worst returns the longest gap that touches the time from a to b.
func (s *stalls) worst(a, b time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	var w time.Duration
	for _, g := range s.gaps {
		if g[1].After(a) && g[0].Before(b) {
			w = max(w, g[1].Sub(g[0]))
		}
	}
	return w
}
