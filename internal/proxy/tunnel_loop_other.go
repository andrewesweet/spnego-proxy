//go:build !linux

package proxy

// The event loop exists on Linux only. Elsewhere goroutines carry each tunnel.
type (
	loopTunnel struct{}
	loopHalf   struct{}
)

func (*tunnel) joinLoop(func()) bool { return false }

func (*ClientSession) beginSetup(fastRequest) (*tunnel, bool) { return nil, false }
func (*tunnel) releaseSetup()                                 {}
