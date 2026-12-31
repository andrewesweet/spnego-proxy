//go:build !unix

package proxy

import "time"

func writeTunnelChunk(c *tunnelConn, p []byte, until time.Time) (int, error) {
	return writeTunnelBuffered(c, p, until)
}
