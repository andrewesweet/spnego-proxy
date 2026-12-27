//go:build unix

package proxy

import (
	"os"
	"syscall"
	"time"
)

// The descriptor was opened non-blocking. Read it directly because the
// Go poller cannot wait for a FIFO writer to close on Darwin. Keep the
// reader open between attempts so a writer can connect at any time.
func readPasswordPipe(f *os.File, deadline time.Time, limit int) ([]byte, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 0, limit)
	for len(buf) < limit {
		if time.Until(deadline) <= 0 {
			return buf, os.ErrDeadlineExceeded
		}
		var n int
		var readErr error
		err = raw.Control(func(fd uintptr) {
			n, readErr = syscall.Read(int(fd), buf[len(buf):limit])
		})
		switch {
		case err != nil:
			return buf, err
		case readErr == syscall.EINTR:
			continue
		case readErr == syscall.EAGAIN || readErr == syscall.EWOULDBLOCK:
			// A writer is connected but has no more data yet.
		case readErr != nil:
			return buf, os.NewSyscallError("read", readErr)
		case n > 0:
			buf = buf[:len(buf)+n]
			continue
		case len(buf) > 0:
			return buf, nil // EOF after data completes the password.
		}
		// EOF before the first byte means the writer may be reopening.
		time.Sleep(min(2*time.Millisecond, time.Until(deadline)))
	}
	return buf, nil
}
