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
	return !r.busy() && r.s.ctx == ctx
}

func (s *ClientSession) joinsLoop() bool {
	if s.plain++; s.plain < s.loopAfter || s.proxyConn == nil || s.ctx.Err() != nil ||
		s.reqReader.Buffered() > 0 || s.proxyConn.reader.Buffered() > 0 || !haveTunnelLoops() {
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
	s.proxyConn.reader.release()
	s.proxyConn = nil
	t := &tunnel{force: s.cfg.force}
	t.halves[0].src, t.halves[1].src = clientSocket, serverSocket
	t.loop.phase = &loopRelay{s: s}
	s.tunnel = t
	return true
}

func (t *tunnel) joinRelay(r *loopRelay, done func()) {
	l := nextTunnelLoop()
	r.waitBegan = time.Now()
	t.halves[1].readable = true // nobody has asked epoll about it yet
	s := l.shared.lock()
	t.loop.slot, t.loop.done = s.takeSlot(t), done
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
		s.freeSlot(t)
		l.shared.unlock()
		t.leaveRelay(r)
		return
	}
	s.joined = append(s.joined, t)
	l.watchForce(t.force, s)
	l.watchForce(r.s.ctx, s)
	if timeout := r.s.cfg.ReadTimeout; timeout > 0 {
		l.wakeBy(s, r.waitBegan.Add(timeout))
	}
	l.shared.unlock()
}

func (l *loopRun) await(t *tunnel, r *loopRelay, now time.Time, timeout time.Duration) {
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

func (l *loopRun) serveRelay(t *tunnel, r *loopRelay) {
	for !t.loop.left() {
		switch {
		case !r.busy() && t.halves[0].readable:
			l.takeRequest(t, r)
		case r.busy() && t.halves[1].readable:
			l.takeAnswer(t, r)
		default:
			return
		}
	}
}

func (l *loopRun) takeRequest(t *tunnel, r *loopRelay) {
	client, server := t.halves[0].src.(*loopSocket), t.halves[1].src.(*loopSocket)
	got, errno := l.readOnce(client.fd)
	switch {
	case errno == syscall.EAGAIN:
		t.halves[0].readable = false
		return
	case errno != 0:
		r.clientErr = client.opError("read", errno)
		l.returnRelay(t, r)
		return
	case len(got) == 0, r.s.ctx.Err() != nil:
		l.endRelay(t, r)
		return
	}
	t.halves[0].readable = len(got) == len(*l.buf) || t.halves[0].readToEnd
	head := l.rewriteRequest(r, got)
	if head == 0 {
		r.fromClient = bytes.Clone(got)
		l.returnRelay(t, r)
		return
	}
	whole := int64(len(got)-head) == r.fast.bodyLen
	if server := &t.halves[1]; whole && (server.readable || l.moreNews) {
		r.notReusable = peekSocket(uintptr(t.loop.fds[1]))
		server.readable = server.readToEnd
	}
	if !whole || r.notReusable != nil {
		r.fast.release()
		r.fromClient = bytes.Clone(got)
		l.returnRelay(t, r)
		return
	}
	r.headLen = len(*r.fast.out)
	out := append(*r.fast.out, got[head:]...)
	*r.fast.out = out
	l.await(t, r, time.Now(), r.s.cfg.ResponseTimeout)
	n, errno := socketWrite(uintptr(server.fd), out)
	if errno != 0 && errno != syscall.EAGAIN {
		r.serverErr = server.opError("write", errno)
		l.returnRelay(t, r)
		return
	}
	if n < len(out) {
		r.toServer = bytes.Clone(out[n:])
		l.returnRelay(t, r)
	}
}

// rewriteRequest gives the length of the head, or 0 if the loop cannot serve it.
func (l *loopRun) rewriteRequest(r *loopRelay, got []byte) int {
	buf := relayBufferPool.Get().(*[]byte)
	if out, head, bodyLen, ok := l.requests.apply(&r.s.cfg, (*buf)[:0], got); ok {
		*buf = out
		r.fast = fastRequest{out: buf, headLen: head, bodyLen: bodyLen}
		return head
	}
	relayBufferPool.Put(buf)
	head := headEnd(got)
	if head == 0 || head > loopHeadMost || isHeadRequest(got) || isConnectHead(got) || !rewriteRequest(&r.s.cfg, got[:head], &r.fast) {
		return 0
	}
	l.requests.learn(&r.s.cfg, got[:head], rewriteForPattern)
	return head
}

// rewriteAnswer puts what goes on for the head in got into l.answer.
func (l *loopRun) rewriteAnswer(r *loopRelay, got []byte) (head int, ok bool) {
	if l.answer, head, r.bodyLeft, ok = l.answers.apply(&r.s.cfg, l.answer[:0], got); ok {
		return head, true
	}
	if head = headEnd(got); head == 0 || head > loopHeadMost {
		return head, false
	}
	if l.answer, r.bodyLeft, ok = appendFastResponse(l.answer[:0], got[:head], r.s.cfg.Pseudonym); ok {
		l.answers.learn(&r.s.cfg, got[:head], rewriteAnswerForPattern)
	}
	return head, ok
}

func (l *loopRun) takeAnswer(t *tunnel, r *loopRelay) {
	client, server := t.halves[0].src.(*loopSocket), t.halves[1].src.(*loopSocket)
	got, errno := l.readOnce(server.fd)
	switch {
	case errno == syscall.EAGAIN:
		t.halves[1].readable = false
		return
	case errno != 0:
		r.serverErr = server.opError("read", errno)
		l.returnRelay(t, r)
		return
	case len(got) == 0:
		l.returnRelay(t, r)
		return
	}
	t.halves[1].readable = len(got) == len(*l.buf) || t.halves[1].readToEnd
	out := got
	if !r.answering {
		var head int
		ok := r.s.ctx.Err() == nil
		if ok {
			head, ok = l.rewriteAnswer(r, got)
		}
		if !ok || r.bodyLeft-int64(len(got)-head) >= spliceWorthwhile {
			r.fromServer = bytes.Clone(got)
			l.returnRelay(t, r)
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
		l.returnRelay(t, r)
		return
	}
	switch {
	case n < len(out):
		r.toClient, r.fromServer = bytes.Clone(out[n:]), bytes.Clone(got)
		l.returnRelay(t, r)
	case r.bodyLeft > 0:
		l.await(t, r, now, r.s.cfg.ResponseTimeout)
	case r.s.ctx.Err() != nil:
		l.endRelay(t, r)
	default:
		r.fast.release()
		r.answering = false
		r.served++
		l.await(t, r, now, r.s.cfg.ReadTimeout)
		if len(got) > 0 {
			r.fromServer = bytes.Clone(got)
			l.returnRelay(t, r)
		}
	}
}

func (l *loopRun) expireRelays() {
	for _, li := range l.relays {
		for t := li.head; t != nil; t = li.head {
			r := t.loop.phase.(*loopRelay)
			if time.Now().Before(r.waitEnds) {
				break
			}
			since := r.waitBegan
			t.halves[0].readable, t.halves[1].readable = true, true
			if l.serveRelay(t, r); !t.loop.left() && r.waitBegan.Equal(since) {
				r.waitExpired = true
				l.returnRelay(t, r)
			}
		}
	}
}

func (l *loopRun) forgetRelay(t *tunnel) {
	if t.loop.list != nil {
		t.loop.list.remove(t)
		t.loop.list = nil
	}
	l.forget(t)
}

func (l *loopRun) endRelay(t *tunnel, r *loopRelay) {
	l.forgetRelay(t)
	r.fast.release()
	_, _ = t.halves[0].src.Close(), t.halves[1].src.Close()
	t.release()
	t.loop.done()
}

func (l *loopRun) returnRelay(t *tunnel, r *loopRelay) {
	for side := range t.halves {
		_ = l.control(syscall.EPOLL_CTL_DEL, t, side, 0)
	}
	l.forgetRelay(t)
	t.leaveRelay(r)
}

func (t *tunnel) leaveRelay(r *loopRelay) {
	place, done := t.place, t.loop.done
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
	s.proxyConn = s.newServerConn(newDirectConn(upstream))
	s.proxyConn.reader.src.pushed = r.fromServer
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
		return s.finishFastResponse(r.toClient, r.bodyLeft, r.fast.bodyLen > 0)
	}
	head := (*r.fast.out)[:r.headLen]
	if e, ok := r.serverErr.(*net.OpError); ok && e.Op == "write" { //nolint:errorlint // made by opError
		req := parseSentHead(head)
		req.Body = http.NoBody
		s.rejectUnsent(req, e)
		return s.retryClient
	}
	var up *upload
	body := r.fast.body(len(r.toServer) == 0)
	if len(r.toServer) > 0 {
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
