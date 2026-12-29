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

type link struct {
	raw  *net.TCPConn
	conn net.Conn

	jobs    chan func()
	pending atomic.Int32
	closed  atomic.Bool

	mu     sync.Mutex
	cond   *sync.Cond
	paused bool

	accepted atomic.Int64
	read     atomic.Int64

	born    time.Time
	written atomic.Int64
}

// Linux loopback uses 64 KiB segments; a receiver with small buffers then does not
// announce new room, and the sender only finds out by a slow timer. Set MSS to 1460.
const segment = 1460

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

// crypto/tls treats a TCP FIN without close_notify as a clean end; eofConn remembers the raw EOF.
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

func (l *link) do(job func()) {
	defer func() { _ = recover() }()
	l.pending.Add(1)
	l.jobs <- job
}

func (l *link) write(buf []byte) error {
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
		case errors.Is(err, io.EOF):
			// A concurrent write can consume ECONNRESET first; Linux counts a FIN as one
			// extra byte in TCP_INFO. TLS has its own end above the TCP.
			if !l.tls() {
				if n, ok := l.arrived(); ok && n == l.read.Load() {
					return EvReset, "reported to a write"
				}
			}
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

func (l *link) endWrite() {
	if tc, ok := l.conn.(*tls.Conn); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = l.raw.CloseWrite()
}

func (l *link) reset() {
	if l.closed.Swap(true) {
		return
	}
	_ = l.raw.SetLinger(0)
	_ = l.raw.Close()
	l.cond.Broadcast()
}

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

// TIOCINQ and TIOCOUTQ report unread bytes and bytes not yet acknowledged in the kernel.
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

// TCP_INFO received bytes remain readable after a reset until the socket is closed.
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
