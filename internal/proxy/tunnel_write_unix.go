//go:build unix

package proxy

import (
	"os"
	"syscall"
	"time"
)

func writeTunnelChunk(c *tunnelConn, p []byte, until time.Time) (int, error) {
	sc, ok := c.Conn.(syscall.Conn)
	if !ok {
		return writeTunnelBuffered(c, p, until)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var n int
	var writeErr error
	err = raw.Write(func(fd uintptr) bool {
		for {
			n, writeErr = syscall.Write(int(fd), p)
			if writeErr != syscall.EINTR {
				return writeErr != syscall.EAGAIN && writeErr != syscall.EWOULDBLOCK
			}
		}
	})
	if err != nil {
		return 0, err
	}
	if writeErr != nil {
		return 0, os.NewSyscallError("write", writeErr)
	}
	return n, nil
}
