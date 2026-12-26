package env

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
)

// Ports for servers that start after the port is chosen come from below the
// kernel's range for outgoing connections and port 0, so the kernel does not
// give one away before the server binds it.
const (
	portLow  = 20000
	portHigh = 32000
)

// claims keeps the claimed ports of this process until it exits.
var claims sync.Map

// claimPort reserves a port among all lab processes in this network namespace.
// krb5kdc binds with SO_REUSEPORT: two KDCs on one port both start, and the
// kernel shares the logins out between them. No check after the start sees it.
func claimPort(port int) bool {
	l, err := net.Listen("unix", fmt.Sprintf("@spnego-lab-port-%d", port))
	if err != nil {
		return false
	}
	claims.Store(port, l)
	return true
}

// FreePort returns a free loopback TCP port that no lab process has claimed.
func FreePort() (int, error) {
	for range 1000 {
		port := portLow + rand.IntN(portHigh-portLow)
		if !claimPort(port) {
			continue
		}
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			continue
		}
		_ = l.Close()
		return port, nil
	}
	return 0, errors.New("no free loopback port found in 1000 tries")
}
