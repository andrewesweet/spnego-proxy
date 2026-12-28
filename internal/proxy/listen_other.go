//go:build !linux

package proxy

import (
	"net"
	"time"
)

func inheritKeepAlive(*net.TCPListener, time.Duration) bool { return false }
