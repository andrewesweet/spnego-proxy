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
	sent           int64
	writing        bool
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

	splicer *splicer // nil until the first bulk transfer
	bulk    bool     // the last read filled the buffer
	noPipe  bool     // splicing failed
}

// newSocketCopier returns nil if the connections are not both plain TCP sockets.
func newSocketCopier(dst, src net.Conn, clock *tunnelClock) *socketCopier {
	dstTCP, srcTCP := tcpConn(dst), tcpConn(src)
	if dstTCP == nil || srcTCP == nil {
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
	defer func() {
		if c.mayWait {
			c.clock.writeDone()
		}
		if c.splicer != nil {
			c.splicer.discard()
		}
	}()
	// Bytes that were written before may have left a write deadline, and wrote
	// sets one only when it has to wait.
	if c.clock.timeout > 0 {
		if err := c.dst.SetWriteDeadline(time.Time{}); err != nil {
			return err
		}
	}
	armed := false
	for {
		if c.clock.stopped.Load() {
			return net.ErrClosed
		}
		if !armed && c.clock.timeout > 0 {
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
		n, err := c.step()
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded) && len(c.held) == 0 && !c.holdsPipe():
			armed = false // the wait for the source ended; ask the clock
		case err != nil:
			return err
		case n == 0:
			return nil
		}
	}
}

// step waits for bytes and forwards them. It returns 0 at the end of the stream.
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
		c.held = nil // it would keep the buffer alive
	}
	return n, err
}

// splice is step for bulk transfers.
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
	for c.splicer.held > 0 {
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

func (c *socketCopier) holdsPipe() bool { return c.splicer != nil && c.splicer.held > 0 }

// wrote records that the destination took n bytes. If it took none, the next
// write waits, and the peer has the whole idle timeout to take something.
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

// flush writes what is held.
func (c *socketCopier) flush() error {
	for len(c.held) > 0 {
		if err := c.dstRaw.Write(c.writeOnce); err != nil {
			return err
		}
		switch {
		case c.errno == syscall.EAGAIN: // only if it may not wait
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
