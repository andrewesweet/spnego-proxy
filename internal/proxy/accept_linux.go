package proxy

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

// directListener accepts clients for the event loops. A connection of the net
// package costs its registration with Go's poller and two more system calls, and
// an open tunnel needs none of them.
type directListener struct {
	file *os.File
	raw  syscall.RawConn
	addr net.Addr
}

// newDirectListener takes the socket over from l, or returns nil if l or the
// settings do not suit.
func newDirectListener(l net.Listener, cfg *Config) *directListener {
	if inherits, ok := l.(keepAliveListener); ok {
		l = inherits.Listener
	}
	tcp, ok := l.(*net.TCPListener)
	if !ok || !setUpTunnels(cfg) || !cfg.clientKeepAlive && !inheritKeepAlive(tcp, cfg.KeepAlive) {
		return nil
	}
	file, err := tcp.File()
	if err != nil {
		return nil
	}
	d := &directListener{file: file, addr: tcp.Addr()}
	if d.raw, err = file.SyscallConn(); err == nil {
		err = d.raw.Control(func(fd uintptr) {
			if errno := socketOption(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1); errno != 0 { // inherited too
				err = errno
			}
		})
	}
	if err != nil || file.SetReadDeadline(time.Time{}) != nil { // Go's poller knows it
		_ = file.Close()
		return nil
	}
	_ = tcp.Close() // the socket goes on listening
	return d
}

func (d *directListener) Close() error { return d.file.Close() }

// accept waits for the next client.
func (d *directListener) accept() (*directClient, error) {
	var client *loopSocket
	var errno syscall.Errno
	err := d.raw.Read(func(fd uintptr) bool {
		for {
			client, errno = socketAccept(int(fd))
			// A client that has gone before the call is no error of the listener.
			if errno != syscall.EINTR && errno != syscall.ECONNABORTED {
				return errno != syscall.EAGAIN
			}
		}
	})
	if err == nil && errno != 0 {
		err = os.NewSyscallError("accept4", errno)
	}
	if err != nil {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: d.addr, Err: err}
	}
	return &directClient{client}, nil
}

// directClient is a client that directListener accepted.
type directClient struct{ socket *loopSocket }

// join has an event loop serve the client. It reports false if the general path
// has to do it. At the end the loop gives back the place and calls done.
func (c *directClient) join(ctx context.Context, cfg *Config, place sessionSlots, done func()) bool {
	if len(cfg.AllowedIPs) > 0 && !ipAllowed(c.socket.remote.Addr().AsSlice(), cfg.AllowedIPs) || debugLogging() {
		return false
	}
	return nextTunnelLoop().joinClient(ctx, c.socket, cfg, place, done)
}

func (c *directClient) netConn(cfg *Config) (net.Conn, error) { return c.socket.netConn(cfg, nil) }

// withZone gives a link-local address the name of its interface, as the net
// package does.
func withZone(addr netip.Addr, id uint32) netip.Addr {
	if id == 0 {
		return addr
	}
	if link, err := net.InterfaceByIndex(int(id)); err == nil {
		return addr.WithZone(link.Name)
	}
	return addr.WithZone(strconv.FormatUint(uint64(id), 10))
}
