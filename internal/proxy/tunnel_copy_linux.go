package proxy

import (
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

type socketCopier struct {
	sent           int64
	writing        bool
	dst            net.Conn // keeps the deadline of a cut
	src            *net.TCPConn
	dstRaw, srcRaw syscall.RawConn
	clock          *tunnelClock

	readOnce  func(fd uintptr) bool
	writeOnce func(fd uintptr) bool

	buf     *[]byte
	held    []byte
	n       int
	errno   syscall.Errno
	mayWait bool

	splicer *splicer
	bulk    bool
	noPipe  bool
}

func newSocketCopier(dst, src net.Conn, clock *tunnelClock) *socketCopier {
	dstTCP, srcTCP := tcpConn(dst), tcpConn(src)
	if dstTCP == nil || srcTCP == nil {
		return nil
	}
	c := &socketCopier{dst: dst, src: srcTCP, clock: clock}
	var err error
	if c.dstRaw, err = dstTCP.SyscallConn(); err != nil {
		return nil
	}
	if c.srcRaw, err = srcTCP.SyscallConn(); err != nil {
		return nil
	}
	c.readOnce, c.writeOnce = c.read, c.write
	return c
}

func tcpConn(conn net.Conn) *net.TCPConn {
	if c, ok := conn.(*tunnelConn); ok {
		conn = c.Conn
	}
	c, _ := conn.(*net.TCPConn)
	return c
}

func (c *socketCopier) copy() error {
	defer func() {
		if c.mayWait {
			c.clock.writeDone()
		}
		if c.splicer != nil {
			c.splicer.pipe.discard()
		}
	}()
	if c.clock.timeout > 0 {
		if err := c.dst.SetWriteDeadline(time.Time{}); err != nil {
			return err
		}
	}
	armed := false
	for {
		if c.clock.reads.stopped() {
			return net.ErrClosed
		}
		if !armed && c.clock.timeout > 0 {
			remaining := c.clock.remaining()
			if remaining <= 0 {
				return errTunnelIdle
			}
			if !c.clock.reads.arm(c.src, time.Now().Add(remaining)) {
				return net.ErrClosed
			}
			armed = true
		}
		n, err := c.step()
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded) && len(c.held) == 0 && !c.holdsPipe():
			armed = false
		case err != nil:
			return err
		case n == 0:
			return nil
		}
	}
}

func (c *socketCopier) step() (int, error) {
	if c.bulk {
		return c.splice()
	}
	if err := c.srcRaw.Read(c.readOnce); err != nil {
		return 0, err
	}
	if c.errno != 0 {
		return 0, os.NewSyscallError("read", c.errno)
	}
	if c.n == 0 {
		return 0, nil
	}
	n := c.n
	c.bulk = n == len(*c.buf) && !c.noPipe
	c.clock.touch()
	c.writing = true
	err := c.flush()
	c.writing = err != nil
	copyBufPool.Put(c.buf)
	c.buf = nil
	if err == nil {
		c.held = nil
	}
	return n, err
}

func (c *socketCopier) splice() (int, error) {
	if c.splicer == nil {
		c.splicer = newSplicer(c.dstRaw, c.srcRaw)
	}
	n, err := c.splicer.take(splicePipeSize)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) && !isExpectedCloseError(err) {
		c.bulk, c.noPipe = false, true
		return c.step()
	}
	if err != nil || n == 0 {
		return 0, err
	}
	c.bulk = n >= spliceWorthwhile
	c.clock.touch()
	c.writing = true
	for c.splicer.pipe.left > 0 {
		c.splicer.mayWait = c.mayWait
		given, err := c.splicer.give()
		if err != nil {
			return 0, err
		}
		if err := c.wrote(given); err != nil {
			return 0, err
		}
	}
	c.writing = false
	return n, nil
}

func (c *socketCopier) holdsPipe() bool { return c.splicer != nil && c.splicer.pipe.left > 0 }

func (c *socketCopier) wrote(n int) error {
	c.sent += int64(n)
	var deadline time.Time
	switch {
	case n == 0:
		if !c.mayWait {
			c.clock.watchWrite()
		}
		deadline = time.Now().Add(c.clock.timeout)
	case !c.mayWait:
		c.clock.touch()
		return nil
	default:
		c.clock.writeDone()
		c.clock.touch()
	}
	c.mayWait = n == 0
	if c.clock.timeout <= 0 {
		return nil
	}
	return c.dst.SetWriteDeadline(deadline)
}

func (c *socketCopier) read(fd uintptr) bool {
	c.buf = copyBufPool.Get().(*[]byte)
	c.n, c.errno = ignoringEINTR(syscall.Read, int(fd), *c.buf)
	if c.errno == 0 && c.n > 0 {
		c.held = (*c.buf)[:c.n]
		return true
	}
	copyBufPool.Put(c.buf)
	c.buf = nil
	return c.errno != syscall.EAGAIN
}

func (c *socketCopier) flush() error {
	for len(c.held) > 0 {
		if err := c.dstRaw.Write(c.writeOnce); err != nil {
			return err
		}
		switch {
		case c.errno == syscall.EAGAIN:
		case c.errno != 0:
			return os.NewSyscallError("write", c.errno)
		case c.n == 0:
			return io.ErrNoProgress
		}
		c.held = c.held[c.n:]
		if err := c.wrote(c.n); err != nil {
			return err
		}
	}
	return nil
}

func (c *socketCopier) write(fd uintptr) bool {
	c.n, c.errno = ignoringEINTR(syscall.Write, int(fd), c.held)
	return c.errno != syscall.EAGAIN || !c.mayWait
}

func ignoringEINTR(call func(int, []byte) (int, error), fd int, p []byte) (int, syscall.Errno) {
	for {
		n, err := call(fd, p)
		if err == nil {
			return n, 0
		}
		var errno syscall.Errno
		if errors.As(err, &errno); errno != syscall.EINTR {
			return 0, errno
		}
	}
}
