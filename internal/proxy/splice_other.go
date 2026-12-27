//go:build !linux

package proxy

import (
	"net"
	"time"
)

// spliceBody moves nothing: only Linux can splice two sockets.
func spliceBody(_, _ net.Conn, n int64, _ time.Duration) (int64, error) { return n, nil }
