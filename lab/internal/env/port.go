package env

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
)

// The range sits below the kernel's outgoing port range and port 0, so the
// kernel will not hand out a chosen port first.
const (
	portLow  = 20000
	portHigh = 32000
)

var claims sync.Map

// krb5kdc binds with SO_REUSEPORT, so two KDCs on one port both start and the
// kernel shares logins between them.
func claimPort(port int) bool {
	l, err := net.Listen("unix", fmt.Sprintf("@spnego-lab-port-%d", port))
	if err != nil {
		return false
	}
	claims.Store(port, l)
	return true
}

func releasePort(port int) {
	if l, ok := claims.LoadAndDelete(port); ok {
		_ = l.(net.Listener).Close()
	}
}

func FreePort() (int, error) {
	for range 1000 {
		port := portLow + rand.IntN(portHigh-portLow)
		if !claimPort(port) {
			continue
		}
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			releasePort(port)
			continue
		}
		_ = l.Close()
		return port, nil
	}
	return 0, errors.New("no free loopback port found in 1000 tries")
}
