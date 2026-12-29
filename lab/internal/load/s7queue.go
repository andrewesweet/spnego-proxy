package load

import (
	"sync"
	"time"
)

type s7Queue struct {
	mu     sync.Mutex
	ring   []slot
	head   uint
	tail   uint
	closed bool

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

func (q *s7Queue) offer(s slot) {
	q.mu.Lock()
	defer q.mu.Unlock()
	select {
	case w := <-q.idle:
		q.wake[w] <- s
		return
	default:
	}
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

func (q *s7Queue) drop() []int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	for ; q.head != q.tail; q.head++ {
		q.notOffered[q.ring[q.head%uint(len(q.ring))].phase]++
	}
	return append([]int64(nil), q.notOffered...)
}
