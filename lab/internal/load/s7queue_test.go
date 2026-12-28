package load

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// The oldest arrival goes first. After 50 ms it is dropped, and it counts
// under its own step.
func TestS7QueueOrderAndLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newS7Queue(2, 2)
		start := time.Now()
		// More than the first ring holds, one every 10 us.
		const n = 3000
		for i := range n {
			q.offer(slot{at: start.Add(time.Duration(i) * 10 * time.Microsecond), seq: int64(i), phase: i / 2000})
		}
		for want := range int64(10) {
			if s, ok := q.take(0); !ok || s.seq != want {
				t.Fatalf("took %d, %t, want %d", s.seq, ok, want)
			}
		}
		// Now the arrivals from 0 to 14.99 ms are older than 50 ms, and the one at 15 ms is not.
		time.Sleep(65 * time.Millisecond)
		if s, ok := q.take(1); !ok || s.seq != 1500 {
			t.Fatalf("took %d, %t, want 1500", s.seq, ok)
		}
		q.close()
		if s, ok := q.take(1); !ok || s.seq != 1501 {
			t.Fatalf("after the close took %d, %t, want 1501", s.seq, ok)
		}
		// 10 to 1499 have expired. 1502 to 2999 still wait at the end, 1000 of them in the second step.
		if got, want := q.drop(), []int64{1490 + 498, 1000}; !slices.Equal(got, want) {
			t.Errorf("not offered %v, want %v", got, want)
		}
		if _, ok := q.take(1); ok {
			t.Error("took an arrival from a closed and empty queue")
		}
	})
}

// Arrivals that nobody takes leave the queue without the help of a worker.
func TestS7QueueShrinksWithoutWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newS7Queue(1, 1)
		for i := range 1000 {
			q.offer(slot{at: time.Now(), seq: int64(i)})
			time.Sleep(time.Millisecond)
		}
		if n := q.tail - q.head; n > 51 {
			t.Errorf("%d arrivals wait at one each millisecond, want at most 51", n)
		}
	})
}

// Idle workers take turns, and the close ends their wait.
func TestS7QueueWakesIdleWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newS7Queue(3, 1)
		got := make([][]int64, 3)
		for id := range got {
			go func() {
				for {
					s, ok := q.take(id)
					if !ok {
						return
					}
					got[id] = append(got[id], s.seq)
				}
			}()
			synctest.Wait()
		}
		for i := range 6 {
			q.offer(slot{at: time.Now(), seq: int64(i)})
			synctest.Wait()
		}
		q.close()
		for id, seqs := range got {
			if want := []int64{int64(id), int64(id) + 3}; !slices.Equal(seqs, want) {
				t.Errorf("worker %d took %v, want %v", id, seqs, want)
			}
		}
	})
}

// Each scheduled arrival is started, not offered or missed, in each step, even
// if the server is far too slow and the run ends with arrivals that wait.
func TestS7CountsAddUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &scServer{delay: 20 * time.Millisecond}
		cfg := baseConfig(ModeS7, "pipe:0")
		cfg.dial = pipeDial(t, srv.handle)
		cfg.waitSlot = virtualWaitSlot
		cfg.Rate = 1000
		cfg.Conns = 4
		cfg.StepDuration = 200 * time.Millisecond
		cfg.FinalDuration = 500 * time.Millisecond
		cfg.Timeout = 5 * time.Second
		cfg.Drain = 300 * time.Millisecond
		res, err := Run(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range res.Steps {
			if st.Scheduled != st.Started+st.NotOffered || st.Missed != 0 || st.Started != st.Success || st.NotOffered == 0 {
				t.Errorf("%s: scheduled %d, started %d, not offered %d, missed %d, good answers %d",
					st.Name, st.Scheduled, st.Started, st.NotOffered, st.Missed, st.Success)
			}
			if w := st.AtEnd; w.Idle+w.Unsent+w.Unanswered+w.Unread != cfg.Conns || w.Unanswered == 0 || w.Waiting == 0 {
				t.Errorf("%s: at the end %+v, want %d busy connections and a queue", st.Name, w, cfg.Conns)
			}
			// 50 ms in the queue and 20 ms at the server.
			if st.Latency.MaxMs > 71 {
				t.Errorf("%s: the slowest answer took %.1f ms, want at most 70", st.Name, st.Latency.MaxMs)
			}
		}
	})
}
