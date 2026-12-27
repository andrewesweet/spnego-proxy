//go:build !linux && !darwin

package proxy

import "net"

func socketAborted(net.Conn, bool) bool { return false }
func acknowledged(net.Conn) bool        { return false }
