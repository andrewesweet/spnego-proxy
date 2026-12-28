package proxy

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The one of the process stays off here. It would begin with whatever test opens
// one tunnel too many, and a synctest bubble does not end with a goroutine of it.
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
		for range 100 { // steady load for ten seconds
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

func TestGivingMemoryBackEmptiesThePools(t *testing.T) {
	const size = 1 << 20
	var released atomic.Int64
	pool := sync.Pool{}
	for range 8 {
		b := new([size]byte)
		runtime.AddCleanup(b, func(int) { released.Add(1) }, 0)
		pool.Put(b)
	}
	tunnelMemory.collect()
	for deadline := time.Now().Add(5 * time.Second); released.Load() < 8; {
		if time.Now().After(deadline) {
			t.Fatalf("%d of 8 spares are gone", released.Load())
		}
		time.Sleep(time.Millisecond)
	}
	runtime.KeepAlive(&pool)
}
