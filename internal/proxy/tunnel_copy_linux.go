package proxy

import (
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

// socketCopier moves the bytes of one tunnel direction between two TCP sockets.
// It takes a buffer only once the source has bytes, so an idle tunnel holds
// none, and it sets a deadline only when it has to wait.
type socketCopier struct {
	dst, src       *net.TCPConn
	dstRaw, srcRaw syscall.RawConn
	clock          *tunnelClock

	// The callbacks are made once, because each would be an allocation.
	readOnce  func(fd uintptr) bool
	writeOnce func(fd uintptr) bool

	buf     *[]byte
	held    []byte // the part of buf that is not written yet
	n       int
	errno   syscall.Errno
	mayWait bool // writeOnce may wait, because the write deadline is set
}

// newSocketCopier returns nil if the connections are not both plain TCP or the
// tunnel has no idle timeout.
func newSocketCopier(dst, src net.Conn, clock *tunnelClock) *socketCopier {
	dstTCP, srcTCP := tcpConn(dst), tcpConn(src)
	if dstTCP == nil || srcTCP == nil || clock.timeout <= 0 {
		return nil
	}
	c := &socketCopier{dst: dstTCP, src: srcTCP, clock: clock}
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

// tcpConn returns the TCP connection behind conn, or nil.
func tcpConn(conn net.Conn) *net.TCPConn {
	if c, ok := conn.(*tunnelConn); ok {
		conn = c.Conn
	}
	c, _ := conn.(*net.TCPConn)
	return c
}

// copy runs until the source ends, a connection fails or the tunnel is idle.
func (c *socketCopier) copy() error {
	armed := false
	for {
		if !armed {
			remaining := c.clock.remaining()
			if remaining <= 0 {
				return errTunnelIdle
			}
			// The deadline is not moved with each read: when it passes, the
			// clock tells how much longer the tunnel may stay quiet.
			if err := c.src.SetReadDeadline(time.Now().Add(remaining)); err != nil {
				return err
			}
			armed = true
		}
		if err := c.srcRaw.Read(c.readOnce); err != nil {
			if isTimeoutError(err) {
				armed = false
				continue
			}
			return err
		}
		if c.errno != 0 {
			return os.NewSyscallError("read", c.errno)
		}
		if c.n == 0 {
			return nil
		}
		c.clock.touch()
		err := c.flush()
		copyBufPool.Put(c.buf)
		c.buf, c.held = nil, nil
		if err != nil {
			return err
		}
	}
}

// read is called when the source may have bytes. It reports false to be called
// again when there are more.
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

// flush writes what is held. The peer has the whole idle timeout to take the
// next bytes.
func (c *socketCopier) flush() error {
	for len(c.held) > 0 {
		if err := c.dstRaw.Write(c.writeOnce); err != nil {
			return err
		}
		if c.errno == syscall.EAGAIN { // only if it may not wait
			if err := c.dst.SetWriteDeadline(time.Now().Add(c.clock.timeout)); err != nil {
				return err
			}
			c.mayWait = true
			continue
		}
		if c.errno != 0 {
			return os.NewSyscallError("write", c.errno)
		}
		if c.n == 0 {
			return io.ErrNoProgress
		}
		c.held = c.held[c.n:]
		c.clock.touch()
		if c.mayWait {
			c.mayWait = false
			if err := c.dst.SetWriteDeadline(time.Time{}); err != nil {
				return err
			}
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
