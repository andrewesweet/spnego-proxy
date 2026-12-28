//go:build !linux

package proxy

import (
	"context"
	"net"
)

// The event loop exists on Linux only. Elsewhere goroutines carry each tunnel.
type (
	loopTunnel struct{}
	loopHalf   struct{ writing bool }
)

func (*tunnel) joinLoop(func()) bool { return false }

const loopAfterRequests = 0

func (*ClientSession) joinsLoop() bool { return false }

// directListener accepts clients for the event loops, elsewhere.
type directListener struct{}

func newDirectListener(net.Listener, *Config) *directListener { return nil }

func (*directListener) accept() (*directClient, error) { return nil, net.ErrClosed }
func (*directListener) Close() error                   { return nil }

type directClient struct{}

func (*directClient) join(context.Context, *Config, sessionSlots, func()) bool { return false }
func (*directClient) netConn(*Config) (net.Conn, error)                        { return nil, net.ErrClosed }
