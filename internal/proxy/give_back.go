package proxy

import (
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"time"
)

// A burst of new tunnels leaves garbage, and Go lets the heap grow to twice of
// what is in use before it collects. Tunnels that then stay idle allocate
// nothing, so no collection follows and the process keeps all of it. So this
// cleans up once when the tunnels have been quiet for a moment, and gives the
// free memory back to the system. The pages of the program go too.
//
// It takes two collections, because a sync.Pool keeps its spares through one.
//
// Under steady load it does nothing: there is always a tunnel that opens or
// closes, and those collections are Go's own.
const (
	giveBackAfter = 500 * time.Millisecond
	giveBackSteps = 2  // looks in that time
	giveBackMin   = 64 // fewer opened and closed tunnels are not worth it
)

// memoryReturner waits for the quiet moment.
type memoryReturner struct {
	changes atomic.Int64 // tunnels opened and closed since the last collection
	waiting atomic.Bool
	collect func()
}

var tunnelMemory = memoryReturner{collect: func() {
	runtime.GC()
	debug.FreeOSMemory()
	dropProgramPages()
}}

// changed records that a tunnel has opened or closed.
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
