package proxy

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func init() { tunnelMemory.waiting.Store(true) }

func TestMemoryIsGivenBackOnceAfterABurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var collections atomic.Int64
		m := memoryReturner{collect: func() { collections.Add(1) }}
		expect := func(what string, want int64) {
			t.Helper()
			synctest.Wait()
			if got := collections.Load(); got != want {
				t.Fatalf("%s: %d collections, want %d", what, got, want)
			}
		}
		for range giveBackMin - 1 {
			m.changed()
		}
		time.Sleep(time.Minute)
		expect("a few tunnels", 0)
		for range 100 {
			m.changed()
			time.Sleep(giveBackAfter / 5)
		}
		expect("tunnels still open and close", 0)
		time.Sleep(2 * giveBackAfter)
		expect("quiet", 1)
		time.Sleep(time.Minute)
		expect("still quiet", 1)
		for range giveBackMin {
			m.changed()
		}
		time.Sleep(2 * giveBackAfter)
		expect("a second burst", 2)
	})
}

func TestGivingBackEmptiesThePools(t *testing.T) {
	spare := new([]byte)
	copyBufPool.Put(spare)
	tunnelMemory.collect()
	if got := copyBufPool.Get().(*[]byte); got == spare {
		t.Error("the pool still holds a spare buffer")
	}
}
