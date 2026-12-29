package proxy

import (
	"context"
	"net"
	"sync"
	"time"
)

type setupContext struct {
	parent context.Context
	client net.Conn

	deadline time.Time

	mu       sync.Mutex
	answered bool
	err      error
	done     chan struct{}
	calls    []*setupCall

	prev, next *setupContext
}

type setupCall struct{ f func() }

var _ context.Context = (*setupContext)(nil)

func newSetupContext(parent context.Context, client net.Conn, limit time.Duration) *setupContext {
	return newSetupContextSince(time.Now(), parent, client, limit)
}

func newSetupContextSince(start time.Time, parent context.Context, client net.Conn, limit time.Duration) *setupContext { //nolint:revive // the order of newSetupContext
	c := &setupContext{parent: parent, client: client}
	if limit > 0 {
		c.deadline = start.Add(limit)
	}
	if earlier, ok := parent.Deadline(); ok && (c.deadline.IsZero() || earlier.Before(c.deadline)) {
		c.deadline = earlier
	}
	setups.add(c)
	return c
}

func (c *setupContext) Deadline() (time.Time, bool) { return c.deadline, !c.deadline.IsZero() }

func (c *setupContext) Done() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done == nil {
		c.done = make(chan struct{})
		if c.err != nil {
			close(c.done)
		}
	}
	return c.done
}

func (c *setupContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire(time.Now())
	return c.err
}

func (c *setupContext) Value(key any) any { return c.parent.Value(key) }

// AfterFunc is the method that package context looks for, to register here instead
// of starting a goroutine that waits for Done.
func (c *setupContext) AfterFunc(f func()) (stop func() bool) {
	call := &setupCall{f}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		go f()
		return func() bool { return false }
	}
	c.calls = append(c.calls, call)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.expire(time.Now())
		for i, other := range c.calls {
			if other == call {
				c.calls = append(c.calls[:i], c.calls[i+1:]...)
				return true
			}
		}
		return false
	}
}

func (c *setupContext) cancel(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finish(err)
}

func (c *setupContext) expire(now time.Time) {
	if !c.answered && !c.deadline.IsZero() && !now.Before(c.deadline) {
		c.finish(context.DeadlineExceeded)
	}
}

func (c *setupContext) finish(err error) {
	if c.err != nil {
		return
	}
	c.err = err
	if c.done != nil {
		close(c.done)
	}
	for _, call := range c.calls {
		go call.f()
	}
	c.calls = nil
}

func (c *setupContext) hasAnswer() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.answered = true
}

func (c *setupContext) end() {
	setups.remove(c)
	c.cancel(context.Canceled)
}

func (c *setupContext) gone() bool {
	err := c.Err()
	return err != nil && err != context.DeadlineExceeded //nolint:errorlint // set by cancel
}

// look ends the context if there is a reason. A FIN of the client can be
// followed by a long download, so only an abort counts. The early bytes of the
// tunnel stay where they are.
func (c *setupContext) look(now time.Time) {
	switch {
	case c.parent.Err() != nil:
		c.cancel(c.parent.Err())
	case socketAborted(c.client, true):
		c.cancel(context.Canceled)
	default:
		c.mu.Lock()
		defer c.mu.Unlock()
		c.expire(now)
	}
}

func (c *setupContext) remaining(now time.Time) (time.Duration, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deadline.Sub(now), c.err == nil && !c.answered && !c.deadline.IsZero()
}

const setupLookInterval = 50 * time.Millisecond

var setups = setupWatch{wake: make(chan struct{}, 1)}

type setupWatch struct {
	mu      sync.Mutex
	head    *setupContext
	running bool
	next    time.Time
	wake    chan struct{}
}

func (w *setupWatch) add(c *setupContext) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if c.next = w.head; c.next != nil {
		c.next.prev = c
	}
	w.head = c
	if !w.running {
		w.running = true
		w.next = time.Time{}
		go w.run()
	} else if !c.deadline.IsZero() && c.deadline.Before(w.next) {
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

func (w *setupWatch) remove(c *setupContext) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if c.prev != nil {
		c.prev.next = c.next
	} else if w.head == c {
		w.head = c.next
	}
	if c.next != nil {
		c.next.prev = c.prev
	}
	c.prev, c.next = nil, nil
}

func (w *setupWatch) run() {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for wait := w.look(time.Now()); wait > 0; wait = w.look(time.Now()) {
		timer.Reset(wait)
		select {
		case <-timer.C:
		case <-w.wake:
		}
	}
}

func (w *setupWatch) look(now time.Time) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.head == nil {
		w.running = false
		return 0
	}
	wait := setupLookInterval
	for c := w.head; c != nil; c = c.next {
		c.look(now)
		if left, ok := c.remaining(now); ok {
			wait = min(wait, max(left, time.Millisecond))
		}
	}
	w.next = now.Add(wait)
	return wait
}
