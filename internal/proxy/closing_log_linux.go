package proxy

import (
	"sync"
	"time"
)

// closingLog writes the last line of the tunnels that an event loop carried.
// Writing may block, so that is not for the loop. A goroutine for each line
// began with a small stack, and slog made it grow every time.
//
// It waits a moment before it writes. A system call that may block wakes a
// watching thread of Go, and with one line at a time every tunnel did that.
type closingLog struct {
	mu      sync.Mutex
	waiting []*tunnel
	wake    chan struct{} // for the first one in waiting
}

const (
	closingLogDelay = 5 * time.Millisecond
	closingLogAhead = 256 // lines that may wait without holding a place of -max-conns
)

func newClosingLog() *closingLog {
	c := &closingLog{wake: make(chan struct{}, 1)}
	go c.run()
	return c
}

// add has t logged. Its sockets are closed already. The loop calls it.
func (c *closingLog) add(t *tunnel) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.waiting) < closingLogAhead {
		t.release() // a client may wait for the place, and need not wait for the line
	}
	c.waiting = append(c.waiting, t)
	if len(c.waiting) == 1 {
		c.wake <- struct{}{} // there is room, because run took the last one before it took waiting
	}
}

func (c *closingLog) run() {
	var spare []*tunnel
	for range c.wake {
		time.Sleep(closingLogDelay)
		c.mu.Lock()
		ended := c.waiting
		c.waiting = spare[:0]
		c.mu.Unlock()
		for i, t := range ended {
			t.logClosed()
			t.release()
			t.leaveGroup()
			t.loop.done()
			ended[i] = nil
		}
		spare = ended
	}
}
