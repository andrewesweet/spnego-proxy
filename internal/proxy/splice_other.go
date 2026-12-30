//go:build !linux

package proxy

import (
	"net"
	"time"
)

func spliceBody(_, _ net.Conn, n int64, _ time.Duration, _ *sendRoom) (int64, error) { return n, nil }
