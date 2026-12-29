package proxy

import "sync"

type guarded[T any] struct {
	mu    sync.Mutex
	value T
}

func (g *guarded[T]) lock() *T {
	g.mu.Lock()
	return &g.value
}

func (g *guarded[T]) unlock() { g.mu.Unlock() }
