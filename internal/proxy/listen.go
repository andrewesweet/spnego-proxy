package proxy

import (
	"context"
	"net"
	"time"
)

// Listen opens the client-facing socket. The proxy has no use for Multipath TCP,
// which Go asks for by default: a kernel without it looks for a module first,
// and one with it does more work for each connection.
//
// Where accepted connections inherit the keep-alive settings of the listener,
// they are made here, once and not for each connection.
func Listen(addr string, keepAlive time.Duration) (net.Listener, error) {
	lc := net.ListenConfig{KeepAlive: -1} // Go's own settings would only be replaced
	lc.SetMultipathTCP(false)
	l, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := l.(*net.TCPListener); ok && inheritKeepAlive(tcp, keepAlive) {
		return keepAliveListener{l}, nil
	}
	return l, nil
}

// keepAliveListener accepts connections that have their keep-alive settings.
type keepAliveListener struct{ net.Listener }
