package proxy

import (
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

const (
	spliceWorthwhile = 32 << 10

	splicePipeSize = 1 << 20 // the most that Linux gives without privileges

	fSetPipeSize = 1031      // F_SETPIPE_SZ
	spliceFlags  = 0x1 | 0x2 // SPLICE_F_MOVE | SPLICE_F_NONBLOCK
)

type splicePipe struct{ r, w int }

var sparePipes = make(chan splicePipe, 4)

func getSplicePipe() (splicePipe, error) {
	select {
	case p := <-sparePipes:
		return p, nil
	default:
	}
	var fds [2]int
	if err := syscall.Pipe2(fds[:], syscall.O_CLOEXEC|syscall.O_NONBLOCK); err != nil {
		return splicePipe{}, os.NewSyscallError("pipe2", err)
	}
	p := splicePipe{r: fds[0], w: fds[1]}
	p.grow()
	return p, nil
}

func (p splicePipe) grow() {
	for size := uintptr(splicePipeSize); size > 64<<10; size /= 4 {
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(p.r), fSetPipeSize, size); errno == 0 {
			return
		}
	}
}

func putSplicePipe(p splicePipe) {
	select {
	case sparePipes <- p:
	default:
		p.close()
	}
}

func (p splicePipe) close() {
	_ = syscall.Close(p.r)
	_ = syscall.Close(p.w)
}

type filledPipe struct {
	splicePipe
	left int
}

func (p *filledPipe) gave(n int) (empty bool) {
	if p.left -= n; p.left > 0 {
		return false
	}
	putSplicePipe(p.splicePipe)
	return true
}

func (p *filledPipe) discard() {
	if p.left > 0 {
		p.close()
		p.left = 0
	}
}

type splicer struct {
	dst, src syscall.RawConn

	inOnce, outOnce func(fd uintptr) bool

	pipe    filledPipe
	limit   int
	n       int
	err     error
	mayWait bool
}

func newSplicer(dst, src syscall.RawConn) *splicer {
	s := &splicer{dst: dst, src: src}
	s.inOnce, s.outOnce = s.in, s.out
	return s
}

func (s *splicer) take(limit int) (int, error) {
	s.limit = limit
	if err := s.src.Read(s.inOnce); err != nil {
		return 0, err
	}
	if s.err != nil || s.n == 0 {
		return 0, s.err
	}
	s.pipe.left = s.n
	return s.n, nil
}

func (s *splicer) in(fd uintptr) bool {
	if s.pipe.splicePipe, s.err = getSplicePipe(); s.err != nil {
		s.n = 0
		return true
	}
	s.n, s.err = splice(int(fd), s.pipe.w, s.limit)
	if s.err == nil && s.n > 0 {
		return true
	}
	putSplicePipe(s.pipe.splicePipe)
	if errors.Is(s.err, syscall.EAGAIN) {
		return false
	}
	s.err = os.NewSyscallError("splice", s.err)
	return true
}

func (s *splicer) give() (int, error) {
	if err := s.dst.Write(s.outOnce); err != nil {
		return 0, err
	}
	switch {
	case errors.Is(s.err, syscall.EAGAIN):
		return 0, nil
	case s.err != nil:
		return 0, os.NewSyscallError("splice", s.err)
	case s.n == 0:
		return 0, io.ErrNoProgress
	}
	s.pipe.gave(s.n)
	return s.n, nil
}

func (s *splicer) out(fd uintptr) bool {
	s.n, s.err = splice(s.pipe.r, int(fd), s.pipe.left)
	return !errors.Is(s.err, syscall.EAGAIN) || !s.mayWait
}

func splice(from, to, limit int) (int, error) {
	for {
		n, err := syscall.Splice(from, nil, to, nil, limit, spliceFlags)
		if !errors.Is(err, syscall.EINTR) {
			return int(max(n, 0)), err
		}
	}
}

func spliceBody(dst, src net.Conn, n int64, timeout time.Duration, room *sendRoom) (int64, error) {
	if n < spliceWorthwhile {
		return n, nil
	}
	src = plainConn(src)
	dstTCP, ok1 := plainConn(dst).(*net.TCPConn)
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
		return n, nil //nolint:nilerr // the copy that follows meets the error
	}
	s := newSplicer(dstRaw, srcRaw)
	s.mayWait = true
	defer s.pipe.discard()
	for n > 0 {
		if timeout > 0 {
			_ = src.SetReadDeadline(time.Now().Add(timeout))
		}
		taken, err := s.take(int(min(n, int64(room.size()))))
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			return n, errResponseTimeout
		case err != nil:
			return n, nil //nolint:nilerr // no pipe, or an error that the copy meets again
		case taken == 0:
			return n, io.ErrUnexpectedEOF
		}
		start := time.Now()
		for s.pipe.left > 0 {
			given, err := s.give()
			if err != nil {
				return n - int64(s.pipe.left), err
			}
			n -= int64(given)
		}
		room.wrote(taken, time.Since(start))
	}
	return 0, nil
}
