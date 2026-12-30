//go:build !linux

package proxy

import "net"

type sendRoom struct{}

func newSendRoom(net.Conn, int64, *responseConn) *sendRoom { return nil }

func (*sendRoom) limit(bool) {}

func boundWrites(client net.Conn, _ *sendRoom) net.Conn { return client }

func writeParts(client net.Conn, parts net.Buffers) (int64, error) { return parts.WriteTo(client) }
