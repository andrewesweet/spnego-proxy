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

	outcome guarded[setupOutcome]

	prev, next *setupContext
}

type setupOutcome struct {
	answered bool
	err      error
	done     chan struct{}
	calls    []*setupCall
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
	o := c.outcome.lock()
	defer c.outcome.unlock()
	if o.done == nil {
		o.done = make(chan struct{})
		if o.err != nil {
			close(o.done)
		}
	}
	return o.done
}

func (c *setupContext) Err() error {
	o := c.outcome.lock()
	defer c.outcome.unlock()
	o.expire(time.Now(), c.deadline)
	return o.err
}

func (c *setupContext) Value(key any) any { return c.parent.Value(key) }

// AfterFunc is the method that package context looks for, to register here instead
// of starting a goroutine that waits for Done.
func (c *setupContext) AfterFunc(f func()) (stop func() bool) {
	call := &setupCall{f}
	o := c.outcome.lock()
	defer c.outcome.unlock()
	if o.err != nil {
		go f()
		return func() bool { return false }
	}
	o.calls = append(o.calls, call)
	return func() bool {
		o := c.outcome.lock()
		defer c.outcome.unlock()
		o.expire(time.Now(), c.deadline)
		for i, other := range o.calls {
			if other == call {
				o.calls = append(o.calls[:i], o.calls[i+1:]...)
				return true
			}
		}
		return false
	}
}

func (c *setupContext) cancel(err error) {
	o := c.outcome.lock()
	defer c.outcome.unlock()
	o.finish(err)
}

func (o *setupOutcome) expire(now, deadline time.Time) {
	if !o.answered && !deadline.IsZero() && !now.Before(deadline) {
		o.finish(context.DeadlineExceeded)
	}
}

func (o *setupOutcome) finish(err error) {
	if o.err != nil {
		return
	}
	o.err = err
	if o.done != nil {
		close(o.done)
	}
	for _, call := range o.calls {
		go call.f()
	}
	o.calls = nil
}

func (c *setupContext) hasAnswer() {
	o := c.outcome.lock()
	defer c.outcome.unlock()
	o.answered = true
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
		o := c.outcome.lock()
		defer c.outcome.unlock()
		o.expire(now, c.deadline)
	}
}

func (c *setupContext) remaining(now time.Time) (time.Duration, bool) {
	o := c.outcome.lock()
	defer c.outcome.unlock()
	return c.deadline.Sub(now), o.err == nil && !o.answered && !c.deadline.IsZero()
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
