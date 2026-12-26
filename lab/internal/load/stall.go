package load

import (
	"sync/atomic"
	"time"
)

const (
	stallGap = 100 * time.Millisecond
	// stallGrain keeps the shared time from being written for every answer. A
	// measured gap can be too long by this much.
	stallGrain = time.Millisecond
)

// stallTracker counts the gaps over stallGap between progress of any worker.
type stallTracker struct {
	base  time.Time
	last  atomic.Int64 // ns since base
	count atomic.Int64
}

func newStallTracker() *stallTracker { return &stallTracker{base: time.Now()} }

func (s *stallTracker) start(t time.Time) {
	if s != nil {
		s.last.Store(int64(t.Sub(s.base)))
	}
}

func (s *stallTracker) observe(t time.Time) {
	if s != nil {
		s.advance(int64(t.Sub(s.base)), int64(stallGrain))
	}
}

func (s *stallTracker) finish(end time.Time) {
	if s != nil {
		s.advance(int64(end.Sub(s.base)), int64(stallGap))
	}
}

// advance moves the last progress to now, unless it is less than grain ahead.
// Only the worker whose swap succeeds counts the gap it closed.
func (s *stallTracker) advance(now, grain int64) {
	for {
		last := s.last.Load()
		if now-last <= grain {
			return
		}
		if s.last.CompareAndSwap(last, now) {
			if now-last > int64(stallGap) {
				s.count.Add(1)
			}
			return
		}
	}
}

func (s *stallTracker) total() int64 {
	if s == nil {
		return 0
	}
	return s.count.Load()
}
