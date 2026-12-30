package proxy

import (
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"time"
)

// Collects and returns free memory to the system once the tunnels have been
// quiet, after a burst that leaves Go's heap grown to twice what is in use.
const (
	giveBackAfter = 500 * time.Millisecond
	giveBackSteps = 2
	giveBackMin   = 64
)

type memoryReturner struct {
	changes atomic.Int64
	waiting atomic.Bool
	collect func()
}

var tunnelMemory = memoryReturner{collect: func() {
	runtime.GC() // a pool keeps its spare buffers through one collection
	debug.FreeOSMemory()
}}

func (m *memoryReturner) changed() {
	if m.changes.Add(1) >= giveBackMin && !m.waiting.Load() && m.waiting.CompareAndSwap(false, true) {
		go m.wait()
	}
}

func (m *memoryReturner) wait() {
	seen, quiet := m.changes.Load(), 0
	for quiet < giveBackSteps {
		time.Sleep(giveBackAfter / giveBackSteps)
		if now := m.changes.Load(); now != seen {
			seen, quiet = now, 0
		} else {
			quiet++
		}
	}
	m.changes.Add(-seen)
	m.waiting.Store(false)
	m.collect()
}
