//go:build !unix

package proxy

import (
	"net"
	"time"
)

func checkSocketSilent(conn net.Conn) error {
	return readUntil(conn, time.Now().Add(time.Millisecond))
}
