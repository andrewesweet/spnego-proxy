package proxy

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// directConn is a TCP connection whose socket calls go straight to the kernel.
//
// Go announces a system call to its scheduler, because the call may block. That
// also wakes a watching thread, which sleeps while the process has nothing to
// do. A proxy with short requests has nothing to do after each of them, so the
// thread woke up for each one. The sockets here never block a call, and the
// announcement has no use.
//
// It also keeps the read deadline away from Go's timers when it can. A deadline
// that moves away with each request stays where it is, and Read looks at the
// current one when the old one has passed.
type directConn struct {
	tcp *net.TCPConn
	raw syscall.RawConn

	// The callbacks are made once, because each would be an allocation.
	readOnce, writeOnce, exchangeOnce func(fd uintptr) bool

	reading sync.Mutex // held during Read and sendIfSilent
	in      []byte
	inLen   int
	inErr   syscall.Errno
	silent  error // what sendIfSilent found; nil once it may send

	writing sync.Mutex // held during Write and sendIfSilent
	out     []byte     // what is not written yet
	outErr  syscall.Errno

	limits sync.Mutex
	limit  time.Time // the read deadline
	armed  time.Time // the one that Go's poller has
	known  bool      // armed is right
}

// newDirectConn returns conn with direct socket calls, or conn itself if it is
// not a TCP connection.
func newDirectConn(conn net.Conn) net.Conn {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return conn
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return conn
	}
	c := &directConn{tcp: tcp, raw: raw}
	c.readOnce, c.writeOnce, c.exchangeOnce = c.read, c.write, c.exchange
	return c
}

// plainConn returns the connection below a directConn, for calls that use Go's
// poller themselves. Its read deadline is the current one then.
func plainConn(conn net.Conn) net.Conn {
	c, ok := conn.(*directConn)
	if !ok {
		return conn
	}
	c.limits.Lock()
	defer c.limits.Unlock()
	if !c.known || !c.armed.Equal(c.limit) {
		_ = c.tcp.SetReadDeadline(c.limit)
	}
	c.known = false // the caller may change it
	return c.tcp
}

func (c *directConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.reading.Lock()
	defer c.reading.Unlock()
	c.in = p
	err := c.wait(c.readOnce)
	c.in = nil
	switch {
	case err != nil:
		return 0, c.opError("read", err)
	case c.inErr != 0:
		return 0, c.opError("read", os.NewSyscallError("read", c.inErr))
	case c.inLen == 0:
		return 0, io.EOF
	}
	return c.inLen, nil
}

// wait runs call when the socket may have bytes, until it reports true or the
// read deadline passes.
func (c *directConn) wait(call func(fd uintptr) bool) error {
	for {
		err := c.raw.Read(call)
		if err == nil || !errors.Is(err, os.ErrDeadlineExceeded) || !c.rearm() {
			return err
		}
	}
}

// rearm reports whether the read deadline has not passed yet, and gives it to
// Go's poller then.
func (c *directConn) rearm() bool {
	c.limits.Lock()
	defer c.limits.Unlock()
	if !c.limit.IsZero() && !time.Now().Before(c.limit) {
		return false
	}
	c.arm()
	return true
}

func (c *directConn) arm() {
	c.armed, c.known = c.limit, c.tcp.SetReadDeadline(c.limit) == nil
}

func (c *directConn) SetReadDeadline(t time.Time) error {
	c.limits.Lock()
	defer c.limits.Unlock()
	c.limit = t
	if c.known && (t.IsZero() || !c.armed.IsZero() && !t.Before(c.armed)) {
		return nil // an earlier one is armed, and rearm corrects it
	}
	c.arm()
	if !c.known {
		return net.ErrClosed
	}
	return nil
}

func (c *directConn) read(fd uintptr) bool {
	c.inLen, c.inErr = socketRead(fd, c.in)
	return c.inErr != syscall.EAGAIN
}

func (c *directConn) Write(p []byte) (int, error) {
	c.writing.Lock()
	defer c.writing.Unlock()
	c.out = p
	err := c.raw.Write(c.writeOnce)
	return c.written(p, err)
}

func (c *directConn) written(p []byte, err error) (int, error) {
	n := len(p) - len(c.out)
	c.out = nil
	switch {
	case err != nil:
		return n, c.opError("write", err)
	case c.outErr != 0:
		return n, c.opError("write", os.NewSyscallError("write", c.outErr))
	}
	return n, nil
}

func (c *directConn) write(fd uintptr) bool {
	for c.outErr = 0; len(c.out) > 0; {
		n, errno := socketWrite(fd, c.out)
		if errno != 0 {
			c.outErr = errno
			return errno != syscall.EAGAIN
		}
		c.out = c.out[n:]
	}
	return true
}

// sendIfSilent writes p if the socket is open and has nothing to read, as
// checkSocketSilent demands, and then waits for the answer. sent is false if it
// is not silent, and err says why. The wait also ends at the read deadline; the
// read that follows meets that again. If the socket does not take all of p at
// once, sendIfSilent writes the rest and does not wait, and waited is false.
//
// A read after a plain write would come too early each time and find nothing.
// Here Go's poller is ready for the answer before p leaves. It forgets what it
// knew when the wait begins, so the look at the socket has to come after that.
func (c *directConn) sendIfSilent(p []byte) (sent, waited bool, err error) {
	c.reading.Lock()
	defer c.reading.Unlock()
	c.writing.Lock()
	c.out, c.outErr, c.silent = p, 0, net.ErrClosed
	_ = c.wait(c.exchangeOnce)
	if c.silent != nil {
		c.out = nil
		c.writing.Unlock()
		return false, false, c.silent
	}
	full := c.outErr == syscall.EAGAIN
	if full {
		c.outErr = 0
	}
	n, err := c.written(p, nil)
	c.writing.Unlock()
	if full {
		_, err = c.Write(p[n:])
	}
	return true, !full, err
}

func (c *directConn) exchange(fd uintptr) bool {
	if c.silent == nil {
		return true // called again, so there is something to read
	}
	if c.silent = peekSocket(fd); c.silent != nil {
		return true
	}
	return !c.write(fd) || c.outErr != 0
}

// peekSocket is checkSocketSilent for a descriptor.
func peekSocket(fd uintptr) error {
	var b [1]byte
	for {
		n, _, errno := syscall.RawSyscall6(syscall.SYS_RECVFROM, fd, uintptr(unsafe.Pointer(&b[0])), 1, //nolint:gosec // b outlives the call
			syscall.MSG_PEEK|syscall.MSG_DONTWAIT, 0, 0)
		switch {
		case errno == syscall.EINTR:
		case errno == syscall.EAGAIN:
			return nil
		case errno != 0:
			return errno
		case n == 0:
			return io.EOF
		default:
			return errUnsolicitedBytes
		}
	}
}

// opError gives an error the form that the net package gives it.
func (c *directConn) opError(op string, err error) error {
	if e := (*net.OpError)(nil); errors.As(err, &e) {
		err = e.Err
	}
	return &net.OpError{Op: op, Net: "tcp", Source: c.tcp.LocalAddr(), Addr: c.tcp.RemoteAddr(), Err: err}
}

func (c *directConn) Close() error                          { return c.tcp.Close() }
func (c *directConn) CloseWrite() error                     { return c.tcp.CloseWrite() }
func (c *directConn) LocalAddr() net.Addr                   { return c.tcp.LocalAddr() }
func (c *directConn) RemoteAddr() net.Addr                  { return c.tcp.RemoteAddr() }
func (c *directConn) SetWriteDeadline(t time.Time) error    { return c.tcp.SetWriteDeadline(t) }
func (c *directConn) SyscallConn() (syscall.RawConn, error) { return c.raw, nil }

func (c *directConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}
