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

// An event loop also serves a client that sends one plain request after the
// other. In a goroutine each of them costs two waits in Go's scheduler, a read
// that finds nothing and the way through the layers of a connection. All of that
// is up to a fifth of the work for a short request.
//
// The loop starts with the connections that a goroutine has opened, after the
// client has shown that it sends plain requests. It knows a request that has
// arrived whole and an answer with a plain head and a short body of known length.
// For everything else it hands what it has to a goroutine, and the general path
// goes on from there. So the general path alone judges, logs and refuses.

const (
	// loopAfterRequests is how many plain requests in a row let a client join an
	// event loop. A move costs about as much as one request.
	loopAfterRequests = 4

	// loopAfterMost limits how that number grows with each move back.
	loopAfterMost = 1 << 12

	// loopHeadMost is what the reader of the general path holds. A longer head has
	// to pass its limits and comes out with its fields in another order.
	loopHeadMost = 4 << 10
)

// loopRelay is what the loop keeps for a client with requests. An exchange is
// under way while fast has a request.
type loopRelay struct {
	s      *ClientSession
	by     time.Time // when the present wait has to be over, or zero
	since  time.Time // when it began
	served int       // requests in the loop

	fast    fastRequest // sent, or on its way
	headLen int         // of the rewritten head in fast.out
	rest    int64       // of the body that the server still has to send
	begun   bool        // the client has a part of the answer

	// A goroutine goes on with these.
	early     []byte // from the client, not used yet
	unsent    []byte // of the request
	got       []byte // from the server, not used yet
	reply     []byte // of the answer, for the client
	clientErr error  // that a call for the client's socket has returned
	serverErr error  // the same for the server's
	notSilent error  // why the kept connection cannot be used again
	expired   bool   // the wait is over
}

func (r *loopRelay) busy() bool { return r.fast.out != nil }

// waitsUnder reports whether a shutdown that ctx announces ends r at once,
// because the client has sent no request.
func (r *loopRelay) waitsUnder(ctx context.Context) bool {
	return r != nil && !r.busy() && r.s.ctx == ctx
}

// joinsLoop reports whether an event loop goes on with the client. s.tunnel holds
// its sockets then.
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

// joinRelay has a loop serve the client of t.
func (t *tunnel) joinRelay(done func()) {
	r, l := t.loop.relay, nextTunnelLoop()
	r.since = time.Now()
	l.mu.Lock()
	t.loop.slot, t.loop.done = l.takeSlot(t), done
	for side := range t.halves {
		t.loop.fds[side] = t.halves[side].src.(*loopSocket).number()
	}
	// Once the loop has seen a socket, it owns t. It waits for mu.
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
		l.wakeBy(r.since.Add(timeout))
	}
	l.mu.Unlock()
}

// await begins a wait that may last for the timeout, if that is positive.
func (l *tunnelLoop) await(t *tunnel, now time.Time, timeout time.Duration) {
	r := t.loop.relay
	r.since = now
	if li := t.loop.list; li != nil {
		li.remove(t)
		t.loop.list, r.by = nil, time.Time{}
	}
	if timeout <= 0 {
		return
	}
	r.by = now.Add(timeout)
	// Waits of one length end in the order in which they began.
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

// serveRelay goes on with the requests of t after an event at one of its sockets.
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

// takeRequest sends the client's next request to the server.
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
	t.halves[0].readable = len(got) == len(*l.buf) || t.halves[0].ending
	head := headEnd(got)
	if head == 0 || head > loopHeadMost || isHeadRequest(got) || isConnectHead(got) || !rewriteRequest(&r.s.cfg, got[:head], &r.fast) {
		r.early = bytes.Clone(got)
		l.returnRelay(t)
		return
	}
	// The next request can wait until this one has its answer, but not here.
	whole := int64(len(got)-head) == r.fast.bodyLen
	if whole {
		r.notSilent = peekSocket(uintptr(server.fd))
	}
	if !whole || r.notSilent != nil {
		r.fast.release()
		r.early = bytes.Clone(got)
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
		r.unsent = bytes.Clone(out[n:])
		l.returnRelay(t)
	}
}

// takeAnswer passes on what has arrived of the answer.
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
		l.returnRelay(t) // the end can be read again
		return
	}
	t.halves[1].readable = len(got) == len(*l.buf) || t.halves[1].ending
	out := got
	if !r.begun {
		head := headEnd(got)
		var ok bool
		if head > 0 && head <= loopHeadMost && r.s.ctx.Err() == nil {
			l.answer, r.rest, ok = appendFastResponse(l.answer[:0], got[:head], r.s.cfg.Pseudonym)
		}
		// A long body is spliced.
		if !ok || r.rest-int64(len(got)-head) >= spliceWorthwhile {
			r.got = bytes.Clone(got)
			l.returnRelay(t)
			return
		}
		r.begun = true
		got = got[head:]
		body := got[:min(r.rest, int64(len(got)))]
		l.answer = append(append(l.answer, crlf...), body...)
		out, got = l.answer, got[len(body):]
		r.rest -= int64(len(body))
	} else {
		out = got[:min(r.rest, int64(len(got)))]
		got = got[len(out):]
		r.rest -= int64(len(out))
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
		r.reply, r.got = bytes.Clone(out[n:]), bytes.Clone(got)
		l.returnRelay(t)
	case r.rest > 0:
		l.await(t, now, r.s.cfg.ResponseTimeout)
	case r.s.ctx.Err() != nil: // the shutdown has passed over a busy client
		l.endRelay(t)
	default:
		r.fast.release()
		r.begun = false
		r.served++
		l.await(t, now, r.s.cfg.ReadTimeout)
		if len(got) > 0 { // nobody has asked for them
			r.got = bytes.Clone(got)
			l.returnRelay(t)
		}
	}
}

// expireRelays ends the waits that are over.
func (l *tunnelLoop) expireRelays() {
	for _, li := range l.relays {
		for t := li.head; t != nil && !time.Now().Before(t.loop.relay.by); t = li.head {
			// Something may have arrived in time while the loop was at work.
			r := t.loop.relay
			since := r.since
			t.halves[0].readable, t.halves[1].readable = true, true
			if l.serveRelay(t); !t.loop.left && r.since.Equal(since) {
				r.expired = true
				l.returnRelay(t)
			}
		}
	}
}

// forgetRelay has the loop drop t.
func (l *tunnelLoop) forgetRelay(t *tunnel) {
	if t.loop.list != nil {
		t.loop.list.remove(t)
		t.loop.list = nil
	}
	l.forget(t)
}

// endRelay ends a client that needs no answer.
func (l *tunnelLoop) endRelay(t *tunnel) {
	l.forgetRelay(t)
	t.loop.relay.fast.release()
	_, _ = t.halves[0].src.Close(), t.halves[1].src.Close()
	t.release()
	t.loop.done()
}

// returnRelay leaves the client to a goroutine.
func (l *tunnelLoop) returnRelay(t *tunnel) {
	for side := range t.halves {
		_ = l.control(syscall.EPOLL_CTL_DEL, t, side, 0)
	}
	l.forgetRelay(t)
	t.leaveRelay()
}

// leaveRelay has a goroutine go on with the client.
func (t *tunnel) leaveRelay() {
	r, place, done := t.loop.relay, t.place, t.loop.done
	client, server := t.halves[0].src.(*loopSocket), t.halves[1].src.(*loopSocket)
	goroutineClients.Add(1) // the loop must not wait before the goroutine runs
	go func() {
		defer goroutineClients.Add(-1)
		if next := r.resume(client, server); next != nil {
			next.place = place
			next.carry(done)
			return
		}
		place.release()
		done()
	}()
}

// resume goes on with the client in the general path. The result is as in serve.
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
	s.mu.Lock() // the shutdown of an earlier serve may look at conn
	s.conn = newDirectConn(conn)
	s.mu.Unlock()
	s.reqReader = newHeadReader(s.conn)
	s.reqReader.src.pushed = r.early
	s.proxyConn = newResponseConn(newDirectConn(upstream), s.cfg.ResponseTimeout)
	s.upstreamReader = newHeadReader(s.proxyConn)
	s.upstreamReader.src.pushed = r.got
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

// finish ends the exchange that is under way. It reports whether the client
// connection may carry a further request.
func (r *loopRelay) finish() bool {
	s := r.s
	s.retryClient, s.interim = false, false
	switch {
	case r.notSilent != nil:
		s.dropProxyConn(r.notSilent)
		return true
	case !r.busy():
		if len(r.early) > 0 {
			s.accepted = r.since
		}
		return !r.expired
	case r.begun:
		s.proxyConn.expired = r.expired
		if r.clientErr != nil {
			logForwardError(r.clientErr, s.proxyConn.RemoteAddr(), s.conn.RemoteAddr())
			return false
		}
		return s.finishFastResponse(r.reply, r.rest)
	}
	head := (*r.fast.out)[:r.headLen]
	if e, ok := r.serverErr.(*net.OpError); ok && e.Op == "write" { //nolint:errorlint // made by opError
		req := parseSentRequest(head)
		req.Body = http.NoBody
		s.rejectUnsent(req, e)
		return s.retryClient
	}
	var up *upload
	var body *uploadBody
	if len(r.unsent) > 0 {
		// The server may answer and never read the rest.
		body = new(uploadBody)
		up = startUpload(s.conn, s.reqReader, s.proxyConn, false, func() error {
			_, err := s.proxyConn.Write(r.unsent)
			body.done = err == nil
			return err
		})
	} else if len(r.got) == 0 {
		s.proxyConn.asked = r.since
	}
	return s.relayFastReply(head, up, body) || s.retryClient
}
