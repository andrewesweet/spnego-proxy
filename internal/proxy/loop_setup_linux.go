package proxy

import (
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"
)

// An event loop sets up a tunnel when nothing about it is special: the client
// has sent a plain CONNECT, a token is at hand, and the upstream proxy has an IP
// address and no TLS. The upstream connection is then a bare socket from the
// start. Go's own would tell its poller about the socket, start a goroutine or
// two, and take the socket away from the poller again a moment later.
//
// The loop knows only the way without a surprise. For everything else, such as a
// refusal, a failed dial or the end of a limit, it hands what it has to connect,
// which has the rules for that.

// loopSetup is what the loop keeps for a tunnel that is not open yet.
type loopSetup struct {
	begunSetup
	socket     *loopSocket // to the upstream proxy
	connecting bool
	out        []byte    // the rest of the request
	limit      time.Time // for the whole set-up, or zero
	by         time.Time // when the present step has to be over, or zero
	readErr    error
}

// beginSetup returns a tunnel for a loop to set up and to carry, or false if the
// set-up is not for a loop. Then nothing has happened.
func (s *ClientSession) beginSetup(fr fastRequest) (*tunnel, bool) {
	start := time.Now()
	client, isTCP := plainConn(s.conn).(*net.TCPConn)
	upstream, err := netip.ParseAddrPort(s.cfg.Upstream)
	if !isTCP || err != nil || !plainDial(&s.cfg, upstream) || !haveTunnelLoops() {
		return nil, false
	}
	grant, ok := readyGrant(s.cfg.Provider)
	if !ok {
		return nil, false
	}
	u := &loopSetup{begunSetup: begunSetup{session: s, fast: fr, start: start, grant: grant, dialing: time.Now()}}
	if limit := s.cfg.TunnelSetupTimeout; limit > 0 {
		u.limit = start.Add(limit)
	}
	if u.socket, err = newLoopSocket(upstream, s.cfg.KeepAlive); err != nil {
		return nil, false
	}
	if !s.cfg.clientKeepAlive {
		configureKeepAlive(s.conn, s.cfg.KeepAlive)
	}
	if !s.joinGroup() {
		_ = u.socket.Close()
		return nil, true // the end of a shutdown has closed the client
	}
	u.dial(upstream)
	t := &tunnel{target: connectTarget(*fr.out), upstream: s.cfg.Upstream, force: s.forceContext(), group: s.cfg.tunnels, begun: &u.begunSetup}
	t.loop.setup = u
	t.halves[0].src, t.halves[1].src = client, u.socket
	return t, true
}

// plainDial reports whether a dial to the upstream proxy needs no more than a
// connect call.
func plainDial(cfg *Config, to netip.AddrPort) bool {
	d := cfg.UpstreamTLS.Dialer
	return !cfg.UpstreamTLS.Enabled && to.Port() != 0 && to.Addr().Zone() == "" && !to.Addr().Is4In6() && !to.Addr().IsUnspecified() &&
		(d == nil || d.LocalAddr == nil && d.Control == nil && d.ControlContext == nil && d.Deadline.IsZero())
}

// dial connects to the proxy and sends the request. On one machine both are done
// at once.
func (u *loopSetup) dial(to netip.AddrPort) {
	if limit := upstreamDialLimit(&u.session.cfg); limit > 0 {
		u.by = u.dialing.Add(limit)
	}
	u.by = earlier(u.by, u.limit)
	u.out = authorizeHead(u.fast.out, u.grant.token)
	u.connecting = true
	if errno := socketConnect(u.socket.fd, to); errno != 0 && errno != syscall.EINPROGRESS {
		u.failDial(errno)
		return
	}
	u.send()
}

func (u *loopSetup) failDial(err error) {
	if errno, ok := err.(syscall.Errno); ok { //nolint:errorlint // it comes from a system call
		err = os.NewSyscallError("connect", errno)
	}
	u.dialErr = &net.OpError{Op: "dial", Net: "tcp", Addr: u.socket.RemoteAddr(), Err: err}
}

// send writes what the socket takes of the request. A socket without a
// connection yet takes nothing, and one whose connect call failed says why.
func (u *loopSetup) send() {
	for len(u.out) > 0 {
		n, errno := socketWrite(uintptr(u.socket.fd), u.out)
		switch {
		case errno == syscall.EAGAIN:
			return
		case errno != 0 && u.connecting:
			u.failDial(errno)
			return
		case errno != 0:
			u.sent, u.sendErr = true, u.opError("write", errno)
			return
		}
		if u.connecting {
			u.connecting, u.by = false, u.limit
		}
		u.out = u.out[n:]
	}
	u.sent, u.out, u.sentAt = true, nil, time.Now()
	u.by = u.limit
	if limit := u.session.cfg.ResponseTimeout; limit > 0 {
		u.by = earlier(u.sentAt.Add(limit), u.limit)
	}
	restoreHead(u.fast.out)
}

func (u *loopSetup) failed() bool { return u.dialErr != nil || u.sendErr != nil }

// opError gives an error of the socket the form that the net package gives it.
func (u *loopSetup) opError(op string, errno syscall.Errno) error {
	e := &net.OpError{Op: op, Net: "tcp", Addr: u.socket.RemoteAddr(), Err: os.NewSyscallError(op, errno)}
	if local, err := syscall.Getsockname(u.socket.fd); err == nil {
		switch a := local.(type) {
		case *syscall.SockaddrInet4:
			e.Source = &net.TCPAddr{IP: a.Addr[:], Port: a.Port}
		case *syscall.SockaddrInet6:
			e.Source = &net.TCPAddr{IP: a.Addr[:], Port: a.Port}
		}
	}
	return e
}

// earlier returns the earlier of two times. Zero means never.
func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// joinSetup hands a tunnel from beginSetup to the loop.
func (l *tunnelLoop) joinSetup(t *tunnel, done func()) bool {
	u := t.loop.setup
	if u.failed() {
		return false
	}
	client, err := takeSocket(t.halves[0].src.(*net.TCPConn))
	if err != nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t.loop = loopTunnel{slot: l.takeSlot(t), fds: [2]int{client.fd, u.socket.fd}, done: done, setup: u}
	events := uint32(epollIn)
	if !u.sent {
		events |= syscall.EPOLLOUT
		t.halves[0].wantsRoom = true
	}
	// Once the loop has seen the second socket, it owns t. It waits for mu.
	t.halves[0].src, t.halves[1].dst = client, client
	t.halves[1].src, t.halves[0].dst = u.socket, u.socket
	if l.control(syscall.EPOLL_CTL_ADD, t, 0, epollIn) != nil || l.control(syscall.EPOLL_CTL_ADD, t, 1, events) != nil {
		l.freeSlot(t)
		_ = l.control(syscall.EPOLL_CTL_DEL, t, 0, 0)
		_ = client.Close()
		return false
	}
	l.joined = append(l.joined, t)
	l.watchForce(t.force)
	if !u.by.IsZero() {
		l.wakeBy(u.by)
	}
	return true
}

// setUp goes on with the set-up of t after an event at one of its sockets.
func (l *tunnelLoop) setUp(t *tunnel, side int, events uint32) {
	u := t.loop.setup
	if side == 0 {
		// A client that has ended its sending can still wait for a download.
		if events&epollGone != 0 && socketAborted(t.halves[0].src, true) {
			l.abandon(t)
		}
		return
	}
	if !u.sent {
		if events&(syscall.EPOLLOUT|epollGone) == 0 {
			return
		}
		u.send()
		if u.failed() {
			l.handBack(t)
			return
		}
		if u.sent {
			l.setupsBy = earlier(l.setupsBy, u.by)
		}
	}
	if !u.sent || !t.halves[1].readable {
		return
	}
	if l.buf == nil {
		l.buf = copyBufPool.Get().(*[]byte)
	}
	n, errno := socketRead(uintptr(u.socket.fd), *l.buf)
	got := (*l.buf)[:n]
	switch {
	case errno == syscall.EAGAIN:
		t.halves[1].readable = false
		return
	case errno != 0:
		u.readErr = u.opError("read", errno)
		l.handBack(t)
		return
	}
	head := headEnd(got)
	reply, ok := appendFastConnectReply(nil, got[:head], u.session.cfg.Pseudonym)
	late := u.over(time.Now()) // also in the same moment as the end of the limit
	if !ok || late {
		if !late {
			u.got = append([]byte(nil), got...)
		}
		l.handBack(t)
		return
	}
	t.halves[1].readable = n == len(*l.buf) || t.halves[1].ending
	l.openTunnel(t, reply, got[head:])
}

func (u *loopSetup) over(now time.Time) bool { return !u.by.IsZero() && !now.Before(u.by) }

// openTunnel turns the set-up into a tunnel. The first thing that it carries is
// the reply, and then early, which arrived behind the server's answer.
func (l *tunnelLoop) openTunnel(t *tunnel, reply, early []byte) {
	s := t.loop.setup.session
	l.endSetup(t)
	t.clock = newTunnelClock(s.cfg.IdleTimeout)
	up, down := &t.halves[0], &t.halves[1]
	up.held = takeBuffered(s.reqReader)
	s.reqReader.release()
	down.held, down.uncounted = append(reply, early...), len(reply)
	up.writable, down.writable = true, true
	if timeout := t.clock.timeout; timeout > 0 {
		t.loop.list = l.idleListFor(timeout)
		t.loop.list.push(t)
	}
	l.advance(t)
}

// endSetup gives up everything that only the set-up of t needed. It closes the
// client's first descriptor; the loop has another one.
func (l *tunnelLoop) endSetup(t *tunnel) {
	u := t.loop.setup
	l.setups.remove(t)
	t.loop.setup, t.begun = nil, nil
	_ = u.session.conn.Close()
	u.fast.release()
}

// abandon ends a set-up without an answer: the client has gone, or the time for
// a shutdown is over.
func (l *tunnelLoop) abandon(t *tunnel) {
	reader := t.loop.setup.session.reqReader
	l.endSetup(t)
	reader.release()
	_, _ = t.halves[0].src.Close(), t.halves[1].src.Close()
	l.forget(t)
	t.leaveGroup()
	t.loop.done()
}

// handBack leaves the rest of a set-up to connect.
func (l *tunnelLoop) handBack(t *tunnel) {
	l.setups.remove(t)
	for side := range t.loop.fds {
		_ = l.control(syscall.EPOLL_CTL_DEL, t, side, 0)
	}
	l.forget(t)
	_ = t.halves[0].src.Close()
	go t.finishSetup(t.loop.done)
}

// releaseSetup prepares t.begun for finishSetup after the loop has finished with
// it or has not taken it.
func (t *tunnel) releaseSetup() {
	u := t.loop.setup
	if u == nil {
		return
	}
	defer u.socket.Close() //nolint:errcheck // nobody can do anything about it
	if !u.sent {
		restoreHead(u.fast.out)
	}
	if u.dialErr != nil {
		return
	}
	if u.connecting {
		u.failDial(os.ErrDeadlineExceeded)
		return
	}
	// The usual connection of the net package, with a descriptor of its own.
	file := os.NewFile(uintptr(u.socket.fd), "upstream")
	defer file.Close() //nolint:errcheck // see above
	u.socket.fd = -1
	peer, err := net.FileConn(file)
	if err != nil {
		u.failDial(err)
		return
	}
	if u.peer = peer; u.readErr != nil || peer.RemoteAddr() == nil {
		u.peer = brokenConn{peer, u.socket.RemoteAddr(), u.readErr}
	}
}

// expire hands the set-ups back whose limit has passed.
func (l *tunnelLoop) expire(now time.Time) {
	l.setupsBy = time.Time{}
	var next *tunnel
	for t := l.setups.head; t != nil; t = next {
		next = t.loop.next
		if u := t.loop.setup; u.over(now) {
			if !u.connecting && !u.sent {
				u.sent, u.sendErr = true, os.ErrDeadlineExceeded
			}
			l.handBack(t)
		} else {
			l.setupsBy = earlier(l.setupsBy, t.loop.setup.by)
		}
	}
}
