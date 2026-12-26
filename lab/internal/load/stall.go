package load

import (
	"sync"
	"time"
)

const stallGap = 100 * time.Millisecond

type stallTracker struct {
	mu    sync.Mutex
	last  time.Time
	count int64
}

func newStallTracker() *stallTracker { return &stallTracker{} }

func (s *stallTracker) start(t time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.last = t
	s.mu.Unlock()
}

func (s *stallTracker) observe(t time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.last.IsZero() || t.Before(s.last) {
		if s.last.IsZero() {
			s.last = t
		}
		s.mu.Unlock()
		return
	}
	if t.Sub(s.last) > stallGap {
		s.count++
	}
	s.last = t
	s.mu.Unlock()
}

func (s *stallTracker) finish(end time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.last.IsZero() && end.After(s.last) && end.Sub(s.last) > stallGap {
		s.count++
		s.last = end
	}
	s.mu.Unlock()
}

func (s *stallTracker) total() int64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}
