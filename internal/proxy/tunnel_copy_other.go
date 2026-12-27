//go:build !linux

package proxy

import "net"

// socketCopier exists on Linux only. Elsewhere idleCopy moves the bytes.
type socketCopier struct {
	sent    int64
	writing bool
}

func newSocketCopier(_, _ net.Conn, _ *tunnelClock) *socketCopier { return nil }

func (*socketCopier) copy() error { return nil }
