package load

import (
	"sync"
	"time"
)

// s7Queue holds the arrivals that no connection was free for, oldest first.
// An arrival waits for at most s7OfferWait after its scheduled time and is
// then dropped and counted under its own step. All arrivals share one ring, so
// an overload costs the generator no goroutine or timer for each.
type s7Queue struct {
	mu     sync.Mutex
	ring   []slot // its length is a power of two
	head   uint
	tail   uint
	closed bool

	// Idle workers take turns, so that the load stays spread over all
	// connections. While one is idle, nothing waits.
	idle       chan int
	wake       []chan slot
	notOffered []int64
}

func newS7Queue(workers, steps int) *s7Queue {
	q := &s7Queue{
		ring:       make([]slot, 1024),
		idle:       make(chan int, workers),
		wake:       make([]chan slot, workers),
		notOffered: make([]int64, steps),
	}
	for i := range q.wake {
		q.wake[i] = make(chan slot, 1)
	}
	return q
}

// offer hands s to an idle worker, or lets it wait.
func (q *s7Queue) offer(s slot) {
	q.mu.Lock()
	defer q.mu.Unlock()
	select {
	case w := <-q.idle:
		q.wake[w] <- s
		return
	default:
	}
	// Workers that are all stuck take nothing, so the queue must shrink here too.
	q.expire(time.Now())
	if n := uint(len(q.ring)); q.tail-q.head == n {
		bigger := make([]slot, 2*n)
		for i := range n {
			bigger[i] = q.ring[(q.head+i)%n]
		}
		q.ring, q.head, q.tail = bigger, 0, n
	}
	q.ring[q.tail%uint(len(q.ring))] = s
	q.tail++
}

// expire drops the arrivals that have waited too long. The lock is held.
func (q *s7Queue) expire(now time.Time) {
	for q.head != q.tail {
		s := &q.ring[q.head%uint(len(q.ring))]
		if now.Sub(s.at) <= s7OfferWait {
			return
		}
		q.notOffered[s.phase]++
		q.head++
	}
}

// take gives worker id the oldest arrival that may still be sent, and waits
// for one if there is none. ok is false once the queue is closed and empty.
func (q *s7Queue) take(id int) (s slot, ok bool) {
	q.mu.Lock()
	q.expire(time.Now())
	if q.head != q.tail {
		s = q.ring[q.head%uint(len(q.ring))]
		q.head++
		q.mu.Unlock()
		return s, true
	}
	if q.closed {
		q.mu.Unlock()
		return slot{}, false
	}
	q.idle <- id
	q.mu.Unlock()
	s, ok = <-q.wake[id]
	return s, ok
}

// close says that no arrival comes any more. The workers still take what waits.
func (q *s7Queue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	for {
		select {
		case w := <-q.idle:
			close(q.wake[w])
		default:
			return
		}
	}
}

// drop ends the queue and returns the arrivals of each step that were never
// offered, with those that still wait.
func (q *s7Queue) drop() []int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	for ; q.head != q.tail; q.head++ {
		q.notOffered[q.ring[q.head%uint(len(q.ring))].phase]++
	}
	return append([]int64(nil), q.notOffered...)
}
