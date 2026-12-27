package proxy

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestIdleTunnelSleepsBetweenWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := newTunnelClock(time.Minute)
		tick := clock.startWatch()
		defer tick.Stop()
		check := func(want bool) {
			t.Helper()
			time.Sleep(50 * time.Millisecond)
			select {
			case <-tick.C:
				if got := clock.pollNeeded(); got != want {
					t.Fatalf("poll = %v, want %v", got, want)
				}
			default:
				if want {
					t.Fatal("missed blocked write")
				}
			}
		}
		check(false)
		clock.watchWrite()
		clock.watchWrite()
		check(true)
		clock.writeDone()
		check(true)
		clock.writeDone()
		check(false)
		check(false)
		clock.watchWrite()
		check(true)
		clock.writeDone()
	})
}
