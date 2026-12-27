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
