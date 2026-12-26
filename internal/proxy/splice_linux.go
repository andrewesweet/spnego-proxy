package proxy

import (
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
)

const (
	// spliceWorthwhile is the number of waiting bytes from which moving them
	// inside the kernel is cheaper than copying them through a buffer.
	spliceWorthwhile = 32 << 10

	// splicePipeSize is the space asked for in a pipe. The kernel may refuse,
	// and then the pipe has 64 KiB.
	splicePipeSize = 512 << 10

	fSetPipeSize = 1031      // F_SETPIPE_SZ
	spliceFlags  = 0x1 | 0x2 // SPLICE_F_MOVE | SPLICE_F_NONBLOCK
)

// splicePipe is the pipe that splice(2) needs between two sockets.
type splicePipe struct {
	r, w    int
	cleanup runtime.Cleanup
}

// splicePipes keeps empty pipes. A pipe that the garbage collector drops is
// closed.
var splicePipes sync.Pool

func getSplicePipe() (*splicePipe, error) {
	if p, ok := splicePipes.Get().(*splicePipe); ok {
		return p, nil
	}
	var fds [2]int
	if err := syscall.Pipe2(fds[:], syscall.O_CLOEXEC|syscall.O_NONBLOCK); err != nil {
		return nil, os.NewSyscallError("pipe2", err)
	}
	_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, uintptr(fds[0]), fSetPipeSize, splicePipeSize)
	p := &splicePipe{r: fds[0], w: fds[1]}
	p.cleanup = runtime.AddCleanup(p, closePipe, fds)
	return p, nil
}

func closePipe(fds [2]int) {
	_ = syscall.Close(fds[0])
	_ = syscall.Close(fds[1])
}

// splicer moves bytes from one TCP socket to another without copying them to
// this process. It holds a pipe only while bytes are on their way.
type splicer struct {
	dst, src syscall.RawConn

	// The callbacks are made once, because each would be an allocation.
	inOnce, outOnce func(fd uintptr) bool

	pipe  *splicePipe
	limit int // most bytes to take
	held  int // bytes in the pipe
	n     int
	err   error
	// mayWait lets outOnce wait for the destination.
	mayWait bool
}

func newSplicer(dst, src syscall.RawConn) *splicer {
	s := &splicer{dst: dst, src: src}
	s.inOnce, s.outOnce = s.in, s.out
	return s
}

// take waits for bytes and moves up to limit of them into the pipe. It returns
// 0 at the end of the stream.
func (s *splicer) take(limit int) (int, error) {
	s.limit = limit
	if err := s.src.Read(s.inOnce); err != nil {
		return 0, err
	}
	if s.err != nil || s.n == 0 {
		return 0, s.err
	}
	s.held = s.n
	return s.n, nil
}

func (s *splicer) in(fd uintptr) bool {
	if s.pipe, s.err = getSplicePipe(); s.err != nil {
		s.n = 0
		return true
	}
	s.n, s.err = splice(int(fd), s.pipe.w, s.limit)
	if s.err == nil && s.n > 0 {
		return true
	}
	splicePipes.Put(s.pipe)
	s.pipe = nil
	if s.err == syscall.EAGAIN {
		return false
	}
	s.err = os.NewSyscallError("splice", s.err)
	return true
}

// give moves bytes from the pipe to the destination and returns their number.
// If the destination takes none, it waits, or returns 0 if mayWait is not set.
func (s *splicer) give() (int, error) {
	if err := s.dst.Write(s.outOnce); err != nil {
		return 0, err
	}
	switch {
	case s.err == syscall.EAGAIN:
		return 0, nil
	case s.err != nil:
		return 0, os.NewSyscallError("splice", s.err)
	case s.n == 0:
		return 0, io.ErrNoProgress
	}
	if s.held -= s.n; s.held == 0 {
		splicePipes.Put(s.pipe)
		s.pipe = nil
	}
	return s.n, nil
}

// discard closes a pipe that still holds bytes, after a failure.
func (s *splicer) discard() {
	if s.pipe == nil {
		return
	}
	s.pipe.cleanup.Stop()
	closePipe([2]int{s.pipe.r, s.pipe.w})
	s.pipe, s.held = nil, 0
}

func (s *splicer) out(fd uintptr) bool {
	s.n, s.err = splice(s.pipe.r, int(fd), s.held)
	return s.err != syscall.EAGAIN || !s.mayWait
}

func splice(from, to, limit int) (int, error) {
	for {
		n, err := syscall.Splice(from, nil, to, nil, limit, spliceFlags)
		if err != syscall.EINTR {
			return int(max(n, 0)), err
		}
	}
}

// spliceBody moves up to n bytes of a message body between two sockets. It
// returns the number of bytes still to be copied, which is not 0 if the
// connections cannot be spliced. timeout, if positive, limits each wait for the
// source.
func spliceBody(dst, src net.Conn, n int64, timeout time.Duration) (int64, error) {
	if n < spliceWorthwhile {
		return n, nil
	}
	dstTCP, ok1 := dst.(*net.TCPConn)
	srcTCP, ok2 := src.(*net.TCPConn)
	if !ok1 || !ok2 {
		return n, nil
	}
	dstRaw, err := dstTCP.SyscallConn()
	if err != nil {
		return n, nil //nolint:nilerr // the copy that follows meets the error
	}
	srcRaw, err := srcTCP.SyscallConn()
	if err != nil {
		return n, nil //nolint:nilerr // as above
	}
	s := newSplicer(dstRaw, srcRaw)
	s.mayWait = true
	defer s.discard()
	for n > 0 {
		if timeout > 0 {
			_ = src.SetReadDeadline(time.Now().Add(timeout))
		}
		taken, err := s.take(int(min(n, 1<<20)))
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			return n, errResponseTimeout
		case err != nil:
			return n, nil //nolint:nilerr // no pipe, or an error that the copy meets again
		case taken == 0:
			return n, io.ErrUnexpectedEOF
		}
		for s.held > 0 {
			given, err := s.give()
			if err != nil {
				return n, err
			}
			n -= int64(given)
		}
	}
	return 0, nil
}
