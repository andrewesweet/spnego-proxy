package trace

import (
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

// Hold the writer just after the kernel has given it the reset. No
// scheduler guarantee puts it back on the CPU before the reader sees EOF.
func TestEndWhileWriterIsDescheduled(t *testing.T) {
	for _, end := range []string{EvEnd, EvReset} {
		t.Run(end, func(t *testing.T) {
			ln, err := listen(false)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			l := newLink(c.(*net.TCPConn), c)
			defer l.close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			p, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if _, err := p.Write([]byte("a")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			l.read.Add(1)
			if end == EvReset {
				if err := p.(*net.TCPConn).SetLinger(0); err != nil {
					t.Fatal(err)
				}
				if err := p.Close(); err != nil {
					t.Fatal(err)
				}
				awaitClosed(t, c.(*net.TCPConn))
				if _, err := c.Write([]byte("b")); !errors.Is(err, syscall.ECONNRESET) {
					t.Fatalf("write: %v", err)
				}
			} else {
				if err := p.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			got, detail := l.readLoop(func([]byte) {})
			if got != end {
				t.Fatalf("got %s (%s), want %s", got, detail, end)
			}
		})
	}
}

// awaitClosed waits until the kernel has processed the peer's reset. Loopback
// may deliver it after the peer's close has returned. TCP_INFO leaves the
// pending error in place for the write.
func awaitClosed(t *testing.T, c *net.TCPConn) {
	t.Helper()
	sc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	const tcpClose = 7
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Microsecond) {
		var state int
		var infoErr error
		if err := sc.Control(func(fd uintptr) {
			// The first byte of struct tcp_info is the state.
			state, infoErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_INFO)
		}); err != nil {
			t.Fatal(err)
		}
		if infoErr != nil {
			t.Fatal(infoErr)
		}
		if state&0xff == tcpClose {
			return
		}
	}
	t.Fatal("the reset did not arrive")
}
