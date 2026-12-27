//go:build !unix

package proxy

import (
	"net"
	"time"
)

// checkSocketSilent returns nil when conn is open and has nothing to read.
func checkSocketSilent(conn net.Conn) error {
	return readUntil(conn, time.Now().Add(time.Millisecond))
}
