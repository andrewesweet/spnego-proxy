//go:build !linux

package proxy

import "net"

type sendRoom struct{}

func newSendRoom(net.Conn, *responseConn) *sendRoom { return nil }

func (*sendRoom) end() {}

func (*sendRoom) letGo() {}

func boundWrites(client net.Conn, _ *sendRoom) net.Conn { return client }
