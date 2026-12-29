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

type loopSetup struct {
	cfg        *Config
	ctx        context.Context
	accepted   time.Time
	fromClient []byte
	stepEnds   time.Time

	begunSetup
	fast       fastRequest
	socket     *loopSocket
	connecting bool
	toSend     []byte
	setupEnds  time.Time
	readErr    error
}

func (u *loopSetup) hasRequest() bool { return u.fast.out != nil }

func (u *loopSetup) waitsUnder(ctx context.Context) bool {
	return u != nil && !u.hasRequest() && u.ctx == ctx
}

func setUpTunnels(cfg *Config) bool {
	_, ok := plainUpstream(cfg)
	return ok && cfg.Pseudonym != "" && fastPathAllowed(cfg) && haveTunnelLoops()
}

func plainUpstream(cfg *Config) (netip.AddrPort, bool) {
	to, err := netip.ParseAddrPort(cfg.Upstream)
	d := cfg.UpstreamTLS.Dialer
	return to, err == nil && !cfg.UpstreamTLS.Enabled &&
		to.Port() != 0 && to.Addr().Zone() == "" && !to.Addr().Is4In6() && !to.Addr().IsUnspecified() &&
		(d == nil || d.LocalAddr == nil && d.Control == nil && d.ControlContext == nil && d.Deadline.IsZero())
}

func (l *tunnelLoop) joinClient(ctx context.Context, client *loopSocket, cfg *Config, place sessionSlots, done func()) bool {
	u := &loopSetup{cfg: cfg, ctx: ctx, accepted: time.Now()}
	if cfg.ReadTimeout > 0 {
		u.stepEnds = u.accepted.Add(cfg.ReadTimeout)
	}
	t := &tunnel{force: cfg.force, place: place}
	t.halves[0].src, t.halves[1].dst = client, client
	l.mu.Lock()
	defer l.mu.Unlock()
	t.loop = loopTunnel{slot: l.takeSlot(t), fds: [2]int32{client.number(), -1}, done: done, setup: u}
	if l.control(syscall.EPOLL_CTL_ADD, t, 0, epollIn) != nil {
		l.freeSlot(t)
		return false
	}
	l.joined = append(l.joined, t)
	l.watchForce(t.force)
	l.watchForce(ctx)
	if !u.stepEnds.IsZero() {
		l.wakeBy(u.stepEnds)
	}
	return true
}

func (l *tunnelLoop) readRequest(t *tunnel) {
	u, client := t.loop.setup, t.halves[0].src.(*loopSocket)
	if u.over(time.Now()) {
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
		l.abandon(t)
		return
	}
	t.halves[0].readable = len(got) == len(*l.buf) || t.halves[0].readToEnd
	head := headEnd(got)
	if !isConnectHead(got[:head]) || !rewriteRequest(u.cfg, got[:head], &u.fast) {
		u.fromClient = bytes.Clone(got)
		l.handBack(t)
		return
	}
	u.fromClient = bytes.Clone(got[head:])
	u.start = time.Now()
	if !l.beginSetup(t) {
		u.fast.release()
		u.fromClient = bytes.Clone(got)
		l.handBack(t)
	}
}

func (l *tunnelLoop) readOnce(fd int) ([]byte, syscall.Errno) {
	if l.buf == nil {
		l.buf = copyBufPool.Get().(*[]byte)
	}
	n, errno := socketRead(uintptr(fd), *l.buf)
	return (*l.buf)[:n], errno
}

func (l *tunnelLoop) beginSetup(t *tunnel) bool {
	u := t.loop.setup
	upstream, _ := plainUpstream(u.cfg)
	grant, ok := readyGrant(u.cfg.Provider)
	if !ok {
		return false
	}
	u.grant = grant
	if limit := u.cfg.TunnelSetupTimeout; limit > 0 {
		u.setupEnds = u.start.Add(limit)
		if !time.Now().Before(u.setupEnds) {
			l.handBack(t)
			return true
		}
	}
	socket, err := newLoopSocket(upstream, u.cfg.KeepAlive)
	if err != nil {
		return false
	}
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
			_ = socket.Close()
			u.socket, u.dialing = nil, time.Time{}
		}
		l.handBack(t)
		return true
	}
	l.nextSetupEnd = earlier(l.nextSetupEnd, u.stepEnds)
	return true
}

func (u *loopSetup) dial(to netip.AddrPort) {
	u.stepEnds = u.setupEnds
	if limit := upstreamDialLimit(u.cfg); limit > 0 {
		u.stepEnds = earlier(u.dialing.Add(limit), u.setupEnds)
	}
	u.toSend = authorizeHead(u.fast.out, u.grant.token)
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

func (u *loopSetup) send() {
	for len(u.toSend) > 0 {
		n, errno := socketWrite(uintptr(u.socket.fd), u.toSend)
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
			u.connecting, u.stepEnds = false, u.setupEnds
		}
		u.toSend = u.toSend[n:]
	}
	u.sent, u.toSend, u.sentAt = true, nil, time.Now()
	u.stepEnds = u.setupEnds
	if limit := u.cfg.ResponseTimeout; limit > 0 {
		u.stepEnds = earlier(u.sentAt.Add(limit), u.setupEnds)
	}
	restoreHead(u.fast.out)
}

func (u *loopSetup) failed() bool { return u.dialErr != nil || u.sendErr != nil }

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func (l *tunnelLoop) setUp(t *tunnel, side int, events uint32) {
	u := t.loop.setup
	if !u.hasRequest() {
		l.readRequest(t)
		if t.loop.left {
			return
		}
	}
	if side == 0 {
		// epoll is edge-triggered here and does not report this again.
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
			l.nextSetupEnd = earlier(l.nextSetupEnd, u.stepEnds)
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
	late := u.over(time.Now())
	if !ok || late {
		if !late {
			u.answerStart = bytes.Clone(got)
		}
		l.handBack(t)
		return
	}
	t.halves[1].readable = len(got) == len(*l.buf) || t.halves[1].readToEnd
	l.openTunnel(t, reply, got[head:])
}

func (u *loopSetup) over(now time.Time) bool { return !u.stepEnds.IsZero() && !now.Before(u.stepEnds) }

func (l *tunnelLoop) openTunnel(t *tunnel, reply, early []byte) {
	u := t.loop.setup
	l.setups.remove(t)
	t.loop.setup = nil
	u.fast.release()
	tunnelMemory.changed()
	t.clock = newTunnelClock(u.cfg.IdleTimeout)
	up, down := &t.halves[0], &t.halves[1]
	up.hold(u.fromClient, 0)
	down.hold(append(reply, early...), len(reply))
	up.writable, down.writable = true, true
	if timeout := t.clock.timeout; timeout > 0 {
		t.loop.list = l.idleListFor(timeout)
		t.loop.list.push(t)
	}
	l.advance(t)
}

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

func (l *tunnelLoop) handBack(t *tunnel) {
	u := t.loop.setup
	l.setups.remove(t)
	_ = l.control(syscall.EPOLL_CTL_DEL, t, 0, 0)
	if u.socket != nil {
		_ = l.control(syscall.EPOLL_CTL_DEL, t, 1, 0)
	}
	l.forget(t)
	t.leaveGroup()
	place, done := t.place, t.loop.done
	go func() {
		if opened := u.serve(t.halves[0].src.(*loopSocket)); opened != nil {
			opened.place = place
			opened.carry(done)
			return
		}
		place.release()
		done()
	}()
}

func (u *loopSetup) serve(client *loopSocket) *tunnel {
	err := u.readErr
	if u.hasRequest() {
		err = nil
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
	s.reqReader.src.pushed = u.fromClient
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

func (l *tunnelLoop) expire(now time.Time) {
	l.nextSetupEnd = time.Time{}
	var next *tunnel
	for t := l.setups.head; t != nil; t = next {
		next = t.loop.next
		if u := t.loop.setup; u.over(now) {
			l.expireOne(t)
		} else {
			l.nextSetupEnd = earlier(l.nextSetupEnd, u.stepEnds)
		}
	}
}

func (l *tunnelLoop) expireOne(t *tunnel) {
	if u := t.loop.setup; u.hasRequest() && !u.connecting && !u.sent {
		u.sent, u.sendErr = true, os.ErrDeadlineExceeded
	}
	l.handBack(t)
}
