package proxy

import "time"

type closingLog struct {
	waiting guarded[[]*tunnel]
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
	waiting := c.waiting.lock()
	defer c.waiting.unlock()
	if len(*waiting) < closingLogAhead {
		t.release()
	}
	*waiting = append(*waiting, t)
	if len(*waiting) == 1 {
		c.wake <- struct{}{}
	}
}

func (c *closingLog) run() {
	var spare []*tunnel
	for range c.wake {
		time.Sleep(closingLogDelay)
		waiting := c.waiting.lock()
		ended := *waiting
		*waiting = spare[:0]
		c.waiting.unlock()
		for i, t := range ended {
			t.end(t.loop.done)
			ended[i] = nil
		}
		spare = ended
	}
}
