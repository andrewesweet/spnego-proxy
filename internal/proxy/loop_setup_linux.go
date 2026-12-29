package proxy

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"
)

// An event loop takes a client from the start and sets up its tunnel when nothing
// about it is special: the first request is a plain CONNECT, a token is at hand,
// and the upstream proxy has an IP address and no TLS. Both connections are then
// bare sockets. Go's own would tell its poller about each socket and start a
// goroutine or two for the tunnel.
//
// The loop knows only the way without a surprise. For everything else, such as
// another request, a refusal, a failed dial or the end of a limit, it hands what
// it has to a goroutine, and the general path goes on from there.

// loopSetup is what the loop keeps for a client without an open tunnel.
type loopSetup struct {
	cfg      *Config
	ctx      context.Context // done when a shutdown begins
	accepted time.Time
	early    []byte    // from the client, not used yet
	by       time.Time // when the present step has to be over, or zero

	// The rest is for a client that has sent its CONNECT.
	begunSetup
	fast       fastRequest
	socket     *loopSocket // to the upstream proxy
	connecting bool
	out        []byte    // the rest of the request
	limit      time.Time // for the whole set-up, or zero
	readErr    error
}

func (u *loopSetup) hasRequest() bool { return u.fast.out != nil }

// waitsUnder reports whether a shutdown that ctx announces ends u at once,
// because the client has not sent a request.
func (u *loopSetup) waitsUnder(ctx context.Context) bool {
	return u != nil && !u.hasRequest() && u.ctx == ctx
}

// setUpTunnels reports whether tunnels with these settings can be set up in an
// event loop.
func setUpTunnels(cfg *Config) bool {
	_, ok := plainUpstream(cfg)
	return ok && cfg.Pseudonym != "" && fastPathAllowed(cfg) && haveTunnelLoops()
}

// plainUpstream returns the address of the upstream proxy if a dial needs no more
// than a connect call.
func plainUpstream(cfg *Config) (netip.AddrPort, bool) {
	to, err := netip.ParseAddrPort(cfg.Upstream)
	d := cfg.UpstreamTLS.Dialer
	return to, err == nil && !cfg.UpstreamTLS.Enabled &&
		to.Port() != 0 && to.Addr().Zone() == "" && !to.Addr().Is4In6() && !to.Addr().IsUnspecified() &&
		(d == nil || d.LocalAddr == nil && d.Control == nil && d.ControlContext == nil && d.Deadline.IsZero())
}

// joinClient has a loop serve a new client, which has a place of -max-conns. At
// the end the loop gives the place back and calls done.
func (l *tunnelLoop) joinClient(ctx context.Context, client *loopSocket, cfg *Config, place sessionSlots, done func()) bool {
	u := &loopSetup{cfg: cfg, ctx: ctx, accepted: time.Now()}
	if cfg.ReadTimeout > 0 {
		u.by = u.accepted.Add(cfg.ReadTimeout)
	}
	t := &tunnel{force: cfg.force, place: place}
	t.halves[0].src, t.halves[1].dst = client, client
	l.mu.Lock()
	defer l.mu.Unlock()
	t.loop = loopTunnel{slot: l.takeSlot(t), fds: [2]int32{client.number(), -1}, done: done, setup: u}
	// Once the loop has seen the socket, it owns t. It waits for mu.
	if l.control(syscall.EPOLL_CTL_ADD, t, 0, epollIn) != nil {
		l.freeSlot(t)
		return false
	}
	l.joined = append(l.joined, t)
	l.watchForce(t.force)
	l.watchForce(ctx)
	if !u.by.IsZero() {
		l.wakeBy(u.by)
	}
	return true
}

// readRequest takes the first request of a client.
func (l *tunnelLoop) readRequest(t *tunnel) {
	u, client := t.loop.setup, t.halves[0].src.(*loopSocket)
	if u.over(time.Now()) {
		// What is there now came too late or was found too late. The general
		// path has the same limit and does not read it either.
		l.handBack(t)
		return
	}
	got, errno := l.readOnce(client.fd)
	switch {
	case errno == syscall.EAGAIN:
		t.halves[0].readable = false
		return
	case errno != 0:
		u.readErr = client.opError("read", errno)
		l.handBack(t)
		return
	case len(got) == 0:
		l.abandon(t)
		return
	}
	if u.ctx.Err() != nil {
		l.abandon(t) // the shutdown began before this request
		return
	}
	t.halves[0].readable = len(got) == len(*l.buf) || t.halves[0].ending
	head := headEnd(got)
	if !isConnectHead(got[:head]) || !rewriteRequest(u.cfg, got[:head], &u.fast) {
		u.early = bytes.Clone(got)
		l.handBack(t)
		return
	}
	u.early = bytes.Clone(got[head:])
	u.start = time.Now()
	if !l.beginSetup(t) {
		// The general path has all of the request.
		u.fast.release()
		u.early = bytes.Clone(got)
		l.handBack(t)
	}
}

// readOnce reads into l.buf.
func (l *tunnelLoop) readOnce(fd int) ([]byte, syscall.Errno) {
	if l.buf == nil {
		l.buf = copyBufPool.Get().(*[]byte)
	}
	n, errno := socketRead(uintptr(fd), *l.buf)
	return (*l.buf)[:n], errno
}

// beginSetup sends the client's CONNECT to the upstream proxy. If it reports
// false, nothing has happened. If the set-up goes no further than the token,
// u.dialing stays zero, and the general path goes on from there.
func (l *tunnelLoop) beginSetup(t *tunnel) bool {
	u := t.loop.setup
	upstream, _ := plainUpstream(u.cfg)
	grant, ok := readyGrant(u.cfg.Provider)
	if !ok {
		return false
	}
	u.grant = grant
	if limit := u.cfg.TunnelSetupTimeout; limit > 0 {
		u.limit = u.start.Add(limit)
		if !time.Now().Before(u.limit) {
			l.handBack(t)
			return true
		}
	}
	socket, err := newLoopSocket(upstream, u.cfg.KeepAlive)
	if err != nil {
		return false
	}
	// After its time for a shutdown Serve waits for the tunnels, so the loop must
	// not wait for Serve here.
	if group := u.cfg.tunnels; group != nil {
		if !group.TryRLock() {
			_ = socket.Close()
			l.abandon(t)
			return true
		}
		t.group = group
	}
	u.socket, u.dialing = socket, time.Now()
	t.target, t.upstream = connectTarget(*u.fast.out), u.cfg.Upstream
	t.halves[1].src, t.halves[0].dst, t.loop.fds[1] = socket, socket, socket.number()
	u.dial(upstream)
	events := uint32(epollIn)
	if !u.sent {
		events |= syscall.EPOLLOUT
		t.halves[0].wantsRoom = true
	}
	if u.failed() {
		l.handBack(t)
		return true
	}
	if l.control(syscall.EPOLL_CTL_ADD, t, 1, events) != nil {
		if !u.sent {
			// The proxy may have a part of the request. The general path sends
			// all of it, so it needs a new connection.
			_ = socket.Close()
			u.socket, u.dialing = nil, time.Time{}
		}
		l.handBack(t)
		return true
	}
	l.setupsBy = earlier(l.setupsBy, u.by)
	return true
}

// dial connects to the proxy and sends the request. On one machine both are done
// at once.
func (u *loopSetup) dial(to netip.AddrPort) {
	u.by = u.limit // and no more the limit for the request
	if limit := upstreamDialLimit(u.cfg); limit > 0 {
		u.by = earlier(u.dialing.Add(limit), u.limit)
	}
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
			u.sent, u.sendErr = true, u.socket.opError("write", errno)
			return
		}
		if u.connecting {
			u.connecting, u.by = false, u.limit
		}
		u.out = u.out[n:]
	}
	u.sent, u.out, u.sentAt = true, nil, time.Now()
	u.by = u.limit
	if limit := u.cfg.ResponseTimeout; limit > 0 {
		u.by = earlier(u.sentAt.Add(limit), u.limit)
	}
	restoreHead(u.fast.out)
}

func (u *loopSetup) failed() bool { return u.dialErr != nil || u.sendErr != nil }

// earlier returns the earlier of two times. Zero means never.
func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// setUp goes on with the set-up of t after an event at one of its sockets.
func (l *tunnelLoop) setUp(t *tunnel, side int, events uint32) {
	u := t.loop.setup
	if !u.hasRequest() {
		l.readRequest(t)
		if t.loop.left {
			return
		}
		// The same event can say that the client has gone. It does not come again.
	}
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
		if u.over(time.Now()) {
			l.expireOne(t)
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
	got, errno := l.readOnce(u.socket.fd)
	switch {
	case errno == syscall.EAGAIN:
		t.halves[1].readable = false
		return
	case errno != 0:
		u.readErr = u.socket.opError("read", errno)
		l.handBack(t)
		return
	}
	head := headEnd(got)
	reply, ok := appendFastConnectReply(nil, got[:head], u.cfg.Pseudonym)
	late := u.over(time.Now()) // also in the same moment as the end of the limit
	if !ok || late {
		if !late {
			u.got = bytes.Clone(got)
		}
		l.handBack(t)
		return
	}
	t.halves[1].readable = len(got) == len(*l.buf) || t.halves[1].ending
	l.openTunnel(t, reply, got[head:])
}

func (u *loopSetup) over(now time.Time) bool { return !u.by.IsZero() && !now.Before(u.by) }

// openTunnel turns the set-up into a tunnel. The first thing that it carries is
// the reply, and then early, which arrived behind the server's answer.
func (l *tunnelLoop) openTunnel(t *tunnel, reply, early []byte) {
	u := t.loop.setup
	l.setups.remove(t)
	t.loop.setup = nil
	u.fast.release()
	tunnelMemory.changed()
	t.clock = newTunnelClock(u.cfg.IdleTimeout)
	up, down := &t.halves[0], &t.halves[1]
	up.hold(u.early, 0)
	down.hold(append(reply, early...), len(reply))
	up.writable, down.writable = true, true
	if timeout := t.clock.timeout; timeout > 0 {
		t.loop.list = l.idleListFor(timeout)
		t.loop.list.push(t)
	}
	l.advance(t)
}

// abandon ends a client that needs no answer: it has gone, or a shutdown ends it.
func (l *tunnelLoop) abandon(t *tunnel) {
	u := t.loop.setup
	l.setups.remove(t)
	u.fast.release()
	_ = t.halves[0].src.Close()
	if u.socket != nil {
		_ = u.socket.Close()
	}
	l.forget(t)
	t.leaveGroup()
	t.release()
	t.loop.done()
}

// handBack leaves the client to a goroutine.
func (l *tunnelLoop) handBack(t *tunnel) {
	u := t.loop.setup
	l.setups.remove(t)
	// The sockets live on in other descriptors.
	_ = l.control(syscall.EPOLL_CTL_DEL, t, 0, 0)
	if u.socket != nil {
		_ = l.control(syscall.EPOLL_CTL_DEL, t, 1, 0)
	}
	l.forget(t)
	t.leaveGroup()
	place, done := t.place, t.loop.done
	goroutineClients.Add(1) // the loop must not wait before the goroutine runs
	go func() {
		defer goroutineClients.Add(-1)
		if opened := u.serve(t.halves[0].src.(*loopSocket)); opened != nil {
			opened.place = place
			opened.carry(done)
			return
		}
		place.release()
		done()
	}()
}

// serve goes on with the client in the general path. It returns the tunnel if
// that has opened one.
func (u *loopSetup) serve(client *loopSocket) *tunnel {
	err := u.readErr
	if u.hasRequest() {
		err = nil // that was the other socket
	}
	conn, err := client.netConn(u.cfg, err)
	if err != nil {
		slog.Error("failed to take over a client connection", "error", err, "client_addr", client.RemoteAddr())
		u.fast.release()
		if u.socket != nil {
			_ = u.socket.Close()
		}
		return nil
	}
	s := newClientSession(u.ctx, conn, *u.cfg)
	s.reqReader.src.pushed = u.early
	if !u.hasRequest() {
		s.accepted = u.accepted
		return s.serve(conn, s.run)
	}
	u.releasePeer()
	return s.serve(conn, func() {
		defer u.fast.release()
		s.connect(connectRequest(*u.fast.out), false, u.fast.out, &u.begunSetup)
	})
}

// releasePeer gives connect the connection to the upstream proxy.
func (u *loopSetup) releasePeer() {
	if !u.sent {
		restoreHead(u.fast.out)
	}
	if u.dialing.IsZero() {
		return
	}
	if u.connecting && u.dialErr == nil {
		u.failDial(os.ErrDeadlineExceeded)
	}
	if u.dialErr != nil {
		_ = u.socket.Close()
		return
	}
	peer, err := u.socket.netConn(u.cfg, u.readErr)
	if err != nil {
		u.failDial(err)
		return
	}
	u.peer = peer
}

// expire hands the set-ups back whose limit has passed.
func (l *tunnelLoop) expire(now time.Time) {
	l.setupsBy = time.Time{}
	var next *tunnel
	for t := l.setups.head; t != nil; t = next {
		next = t.loop.next
		if u := t.loop.setup; u.over(now) {
			l.expireOne(t)
		} else {
			l.setupsBy = earlier(l.setupsBy, u.by)
		}
	}
}

// expireOne hands t back, whose limit has passed.
func (l *tunnelLoop) expireOne(t *tunnel) {
	if u := t.loop.setup; u.hasRequest() && !u.connecting && !u.sent {
		u.sent, u.sendErr = true, os.ErrDeadlineExceeded
	}
	l.handBack(t)
}
