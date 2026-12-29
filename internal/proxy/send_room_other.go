//go:build !linux

package proxy

import "net"

type sendRoom struct{}

func newSendRoom(net.Conn) *sendRoom { return nil }

func (*sendRoom) limit(bool) {}

func boundWrites(client net.Conn, _ *sendRoom) net.Conn { return client }
