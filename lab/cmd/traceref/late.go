package main

import (
	"maps"
	"net"
	"syscall"
	"time"
)

func init() {
	maps.Copy(faults, map[string]string{
		"client-bound": "HTTP-20: keeps 16 KiB for a client that does not read, and reads no upload until the answer is out",
	})
	maps.Copy(variants, map[string]string{
		"client-bound-lifted": "HTTP-20: the same, but lifts the bound for a client that sends",
		"answer-first":        "HTTP-20: reads no upload until an early answer is out, and leaves the bound to the kernel",
	})
}

func (s *server) boundsClient() bool {
	return s.fault == "client-bound" || s.variant == "client-bound-lifted"
}

func (s *server) answersFirst() bool { return s.boundsClient() || s.variant == "answer-first" }

func boundUnsent(c *net.TCPConn, size int) {
	const notSentLowat = 25
	if raw, err := c.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, notSentLowat, size)
		})
	}
}

// The caller ends the bound once the answer is out.
func (x *exchange) boundAnswer() (end func()) {
	if !x.s.boundsClient() {
		return func() {}
	}
	c := x.client.raw
	boundUnsent(c, 16<<10)
	out := make(chan struct{})
	if x.s.variant == "client-bound-lifted" {
		go func() {
			for {
				select {
				case <-out:
					return
				case <-time.After(5 * time.Millisecond):
				}
				x.mu.Lock()
				sends := len(x.client.held) > 0
				x.mu.Unlock()
				if sends {
					boundUnsent(c, 0)
					return
				}
			}
		}()
	}
	return func() { close(out) }
}
