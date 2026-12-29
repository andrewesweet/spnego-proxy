package proxy

import (
	"sync"
	"time"
)

type closingLog struct {
	mu      sync.Mutex
	waiting []*tunnel
	wake    chan struct{}
}

const (
	closingLogDelay = 5 * time.Millisecond
	closingLogAhead = 256
)

func newClosingLog() *closingLog {
	c := &closingLog{wake: make(chan struct{}, 1)}
	go c.run()
	return c
}

func (c *closingLog) add(t *tunnel) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.waiting) < closingLogAhead {
		t.release()
	}
	c.waiting = append(c.waiting, t)
	if len(c.waiting) == 1 {
		c.wake <- struct{}{}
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
