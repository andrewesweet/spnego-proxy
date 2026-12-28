//go:build !linux

package proxy

import "net"

func holdFirstAck(d *net.Dialer) *net.Dialer { return d }
