package proxy

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"syscall"
	"time"
)

const (
	loopAfterRequests = 4

	loopAfterMost = 1 << 12

	loopHeadMost = 4 << 10
)

type loopRelay struct {
	s         *ClientSession
	waitEnds  time.Time
	waitBegan time.Time
	served    int

	fast      fastRequest
	headLen   int
	bodyLeft  int64
	answering bool

	fromClient  []byte
	toServer    []byte
	fromServer  []byte
	toClient    []byte
	clientErr   error
	serverErr   error
	notReusable error
	waitExpired bool
}

func (r *loopRelay) busy() bool { return r.fast.out != nil }

func (r *loopRelay) waitsUnder(ctx context.Context) bool {
	return r != nil && !r.busy() && r.s.ctx == ctx
}

func (s *ClientSession) joinsLoop() bool {
	if s.plain++; s.plain < s.loopAfter || s.proxyConn == nil || s.ctx.Err() != nil ||
		s.reqReader.Buffered() > 0 || s.upstreamReader.Buffered() > 0 || !haveTunnelLoops() {
		return false
	}
	client, ok1 := s.conn.(*directConn)
	server, ok2 := s.proxyConn.Conn.(*directConn)
	if !ok1 || !ok2 {
		return false
	}
	clientSocket, err := takeSocket(client.tcp)
	if err != nil {
		return false
	}
	serverSocket, err := takeSocket(server.tcp)
	if err != nil {
		_ = clientSocket.Close()
		return false
	}
	_, _ = client.Close(), server.Close()
	s.reqReader.release()
	s.upstreamReader.release()
	s.proxyConn, s.upstreamReader = nil, nil
	t := &tunnel{force: s.cfg.force}
	t.halves[0].src, t.halves[1].src = clientSocket, serverSocket
	t.loop.relay = &loopRelay{s: s}
	s.tunnel = t
	return true
}

func (t *tunnel) joinRelay(done func()) {
	r, l := t.loop.relay, nextTunnelLoop()
	r.waitBegan = time.Now()
	l.mu.Lock()
	t.loop.slot, t.loop.done = l.takeSlot(t), done
	for side := range t.halves {
		t.loop.fds[side] = t.halves[side].src.(*loopSocket).number()
	}
	err := l.control(syscall.EPOLL_CTL_ADD, t, 0, epollIn)
	if err == nil {
		if err = l.control(syscall.EPOLL_CTL_ADD, t, 1, epollIn); err != nil {
			_ = l.control(syscall.EPOLL_CTL_DEL, t, 0, 0)
		}
	}
	if err != nil {
		l.freeSlot(t)
		l.mu.Unlock()
		t.leaveRelay()
		return
	}
	l.joined = append(l.joined, t)
	l.watchForce(t.force)
	l.watchForce(r.s.ctx)
	if timeout := r.s.cfg.ReadTimeout; timeout > 0 {
		l.wakeBy(r.waitBegan.Add(timeout))
	}
	l.mu.Unlock()
}

func (l *tunnelLoop) await(t *tunnel, now time.Time, timeout time.Duration) {
	r := t.loop.relay
	r.waitBegan = now
	if li := t.loop.list; li != nil {
		li.remove(t)
		t.loop.list, r.waitEnds = nil, time.Time{}
	}
	if timeout <= 0 {
		return
	}
	r.waitEnds = now.Add(timeout)
	for _, li := range l.relays {
		if li.timeout == timeout {
			t.loop.list = li
		}
	}
	if t.loop.list == nil {
		t.loop.list = &idleList{timeout: timeout}
		l.relays = append(l.relays, t.loop.list)
	}
	t.loop.list.push(t)
}

func (l *tunnelLoop) serveRelay(t *tunnel) {
	r := t.loop.relay
	for !t.loop.left {
		switch {
		case !r.busy() && t.halves[0].readable:
			l.takeRequest(t)
		case r.busy() && t.halves[1].readable:
			l.takeAnswer(t)
		default:
			return
		}
	}
}

func (l *tunnelLoop) takeRequest(t *tunnel) {
	r, client, server := t.loop.relay, t.halves[0].src.(*loopSocket), t.halves[1].src.(*loopSocket)
	got, errno := l.readOnce(client.fd)
	switch {
	case errno == syscall.EAGAIN:
		t.halves[0].readable = false
		return
	case errno != 0:
		r.clientErr = client.opError("read", errno)
		l.returnRelay(t)
		return
	case len(got) == 0, r.s.ctx.Err() != nil:
		l.endRelay(t)
		return
	}
	t.halves[0].readable = len(got) == len(*l.buf) || t.halves[0].readToEnd
	head := headEnd(got)
	if head == 0 || head > loopHeadMost || isHeadRequest(got) || isConnectHead(got) || !rewriteRequest(&r.s.cfg, got[:head], &r.fast) {
		r.fromClient = bytes.Clone(got)
		l.returnRelay(t)
		return
	}
	whole := int64(len(got)-head) == r.fast.bodyLen
	if whole {
		r.notReusable = peekSocket(uintptr(server.fd))
	}
	if !whole || r.notReusable != nil {
		r.fast.release()
		r.fromClient = bytes.Clone(got)
		l.returnRelay(t)
		return
	}
	r.headLen = len(*r.fast.out)
	out := append(*r.fast.out, got[head:]...)
	*r.fast.out = out
	l.await(t, time.Now(), r.s.cfg.ResponseTimeout)
	n, errno := socketWrite(uintptr(server.fd), out)
	if errno != 0 && errno != syscall.EAGAIN {
		r.serverErr = server.opError("write", errno)
		l.returnRelay(t)
		return
	}
	if n < len(out) {
		r.toServer = bytes.Clone(out[n:])
		l.returnRelay(t)
	}
}

func (l *tunnelLoop) takeAnswer(t *tunnel) {
	r, client, server := t.loop.relay, t.halves[0].src.(*loopSocket), t.halves[1].src.(*loopSocket)
	got, errno := l.readOnce(server.fd)
	switch {
	case errno == syscall.EAGAIN:
		t.halves[1].readable = false
		return
	case errno != 0:
		r.serverErr = server.opError("read", errno)
		l.returnRelay(t)
		return
	case len(got) == 0:
		l.returnRelay(t)
		return
	}
	t.halves[1].readable = len(got) == len(*l.buf) || t.halves[1].readToEnd
	out := got
	if !r.answering {
		head := headEnd(got)
		var ok bool
		if head > 0 && head <= loopHeadMost && r.s.ctx.Err() == nil {
			l.answer, r.bodyLeft, ok = appendFastResponse(l.answer[:0], got[:head], r.s.cfg.Pseudonym)
		}
		if !ok || r.bodyLeft-int64(len(got)-head) >= spliceWorthwhile {
			r.fromServer = bytes.Clone(got)
			l.returnRelay(t)
			return
		}
		r.answering = true
		got = got[head:]
		body := got[:min(r.bodyLeft, int64(len(got)))]
		l.answer = append(append(l.answer, crlf...), body...)
		out, got = l.answer, got[len(body):]
		r.bodyLeft -= int64(len(body))
	} else {
		out = got[:min(r.bodyLeft, int64(len(got)))]
		got = got[len(out):]
		r.bodyLeft -= int64(len(out))
	}
	now := time.Now()
	n, errno := socketWrite(uintptr(client.fd), out)
	if errno != 0 && errno != syscall.EAGAIN {
		r.clientErr = client.opError("write", errno)
		l.returnRelay(t)
		return
	}
	switch {
	case n < len(out):
		r.toClient, r.fromServer = bytes.Clone(out[n:]), bytes.Clone(got)
		l.returnRelay(t)
	case r.bodyLeft > 0:
		l.await(t, now, r.s.cfg.ResponseTimeout)
	case r.s.ctx.Err() != nil:
		l.endRelay(t)
	default:
		r.fast.release()
		r.answering = false
		r.served++
		l.await(t, now, r.s.cfg.ReadTimeout)
		if len(got) > 0 {
			r.fromServer = bytes.Clone(got)
			l.returnRelay(t)
		}
	}
}

func (l *tunnelLoop) expireRelays() {
	for _, li := range l.relays {
		for t := li.head; t != nil && !time.Now().Before(t.loop.relay.waitEnds); t = li.head {
			r := t.loop.relay
			since := r.waitBegan
			t.halves[0].readable, t.halves[1].readable = true, true
			if l.serveRelay(t); !t.loop.left && r.waitBegan.Equal(since) {
				r.waitExpired = true
				l.returnRelay(t)
			}
		}
	}
}

func (l *tunnelLoop) forgetRelay(t *tunnel) {
	if t.loop.list != nil {
		t.loop.list.remove(t)
		t.loop.list = nil
	}
	l.forget(t)
}

func (l *tunnelLoop) endRelay(t *tunnel) {
	l.forgetRelay(t)
	t.loop.relay.fast.release()
	_, _ = t.halves[0].src.Close(), t.halves[1].src.Close()
	t.release()
	t.loop.done()
}

func (l *tunnelLoop) returnRelay(t *tunnel) {
	for side := range t.halves {
		_ = l.control(syscall.EPOLL_CTL_DEL, t, side, 0)
	}
	l.forgetRelay(t)
	t.leaveRelay()
}

func (t *tunnel) leaveRelay() {
	r, place, done := t.loop.relay, t.place, t.loop.done
	client, server := t.halves[0].src.(*loopSocket), t.halves[1].src.(*loopSocket)
	go func() {
		if next := r.resume(client, server); next != nil {
			next.place = place
			next.carry(done)
			return
		}
		place.release()
		done()
	}()
}

func (r *loopRelay) resume(client, server *loopSocket) *tunnel {
	defer r.fast.release()
	s := r.s
	conn, err := client.netConn(&s.cfg, r.clientErr)
	if err != nil {
		slog.Error("failed to take over a client connection", "error", err, "client_addr", client.RemoteAddr())
		_ = server.Close()
		return nil
	}
	upstream, err := server.netConn(&s.cfg, r.serverErr)
	if err != nil {
		slog.Error("failed to take over an upstream connection", "error", err, "client_addr", client.RemoteAddr())
		_ = conn.Close()
		return nil
	}
	s.mu.Lock()
	s.conn = newDirectConn(conn)
	s.mu.Unlock()
	s.reqReader = newHeadReader(s.conn)
	s.reqReader.src.pushed = r.fromClient
	s.proxyConn = newResponseConn(newDirectConn(upstream), s.cfg.ResponseTimeout)
	s.upstreamReader = newHeadReader(s.proxyConn)
	s.upstreamReader.src.pushed = r.fromServer
	s.tunnel, s.first, s.plain = nil, 1, 0
	if r.served >= loopAfterRequests*4 {
		s.loopAfter = loopAfterRequests
	} else {
		s.loopAfter = min(2*s.loopAfter, loopAfterMost)
	}
	return s.serve(conn, func() {
		if r.finish() {
			s.run()
		}
	})
}

func (r *loopRelay) finish() bool {
	s := r.s
	s.retryClient, s.interim = false, false
	switch {
	case r.notReusable != nil:
		s.dropProxyConn(r.notReusable)
		return true
	case !r.busy():
		if len(r.fromClient) > 0 {
			s.accepted = r.waitBegan
		}
		return !r.waitExpired
	case r.answering:
		s.proxyConn.expired = r.waitExpired
		if r.clientErr != nil {
			logForwardError(r.clientErr, s.proxyConn.RemoteAddr(), s.conn.RemoteAddr())
			return false
		}
		return s.finishFastResponse(r.toClient, r.bodyLeft)
	}
	head := (*r.fast.out)[:r.headLen]
	if e, ok := r.serverErr.(*net.OpError); ok && e.Op == "write" { //nolint:errorlint // made by opError
		req := parseSentHeadInPlace(head)
		req.Body = http.NoBody
		s.rejectUnsent(req, e)
		return s.retryClient
	}
	var up *upload
	var body *uploadBody
	if len(r.toServer) > 0 {
		body = new(uploadBody)
		up = startUpload(s.conn, s.reqReader, s.proxyConn, false, func() error {
			_, err := s.proxyConn.Write(r.toServer)
			body.done = err == nil
			return err
		})
	} else if len(r.fromServer) == 0 {
		s.proxyConn.waitBegan = r.waitBegan
	}
	return s.relayFastReply(head, up, body) || s.retryClient
}
