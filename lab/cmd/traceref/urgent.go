package main

import (
	"io"
	"net"
	"syscall"
	"time"
	"unsafe"
)

// markConn stops at a TCP urgent mark in the ways of the urgent-* faults.
type markConn struct {
	*net.TCPConn
	fault string
	dead  chan struct{}
	at    bool // the last read ended at a mark
}

// urgent is how the proxy reads from c.
func (s *server) urgent(c *net.TCPConn) net.Conn {
	switch {
	case s.variant == "urgent-inline":
		if raw, err := c.SyscallConn(); err == nil {
			_ = raw.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_OOBINLINE, 1)
			})
		}
	case s.fault == "urgent-waits", s.fault == "urgent-tick", s.fault == "urgent-ends":
		return &markConn{TCPConn: c, fault: s.fault, dead: s.dead}
	}
	return c
}

func (c *markConn) Read(p []byte) (int, error) {
	if c.at {
		switch c.fault {
		case "urgent-ends":
			return 0, io.EOF
		case "urgent-waits":
			<-c.dead // no case sends more bytes
		case "urgent-tick":
			select {
			case <-c.dead:
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
	n, err := c.TCPConn.Read(p)
	c.at = n > 0 && atMark(c.TCPConn)
	return n, err
}

// atMark is sockatmark(3).
func atMark(c *net.TCPConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	const siocatmark = 0x8905
	var at int32
	err = raw.Control(func(fd uintptr) {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, siocatmark, uintptr(unsafe.Pointer(&at))); e != 0 {
			at = 0
		}
	})
	return err == nil && at == 1
}
