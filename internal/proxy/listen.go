package proxy

import (
	"context"
	"net"
	"time"
)

// Listen opens the client-facing socket with Multipath TCP disabled and keep-alive set on the listener.
func Listen(addr string, keepAlive time.Duration) (net.Listener, error) {
	lc := net.ListenConfig{KeepAlive: -1}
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

type keepAliveListener struct{ net.Listener }
