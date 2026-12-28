package proxy

import (
	"errors"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// inheritKeepAlive gives the listening socket the settings of
// configureKeepAlive. Linux copies them to each connection.
func inheritKeepAlive(l *net.TCPListener, period time.Duration) bool {
	if period <= 0 {
		return true // the default is off
	}
	raw, err := l.SyscallConn()
	if err != nil {
		return false
	}
	seconds := int((period + time.Second - 1) / time.Second) // as the net package rounds
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		sockErr = errors.Join(
			unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, seconds),
			unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, seconds),
			unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPCNT, keepAliveProbes),
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1),
		)
	})
	return err == nil && sockErr == nil
}
