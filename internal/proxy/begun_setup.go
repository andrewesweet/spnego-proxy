package proxy

import (
	"net"
	"time"
)

// begunSetup is a tunnel set-up that began outside of connect, which finishes
// it: its first attempt takes from here what has happened already.
type begunSetup struct {
	session *ClientSession
	fast    fastRequest
	start   time.Time // of the whole set-up
	grant   tokenGrant
	dialing time.Time // when the dial began
	dialErr error
	peer    net.Conn  // nil if there was no connection
	sent    bool      // the request went to peer, or sendErr says why not
	sentAt  time.Time // the wait for the answer began
	sendErr error
	got     []byte // the start of the answer
}

// brokenConn is a connection that has failed. The kernel has forgotten its
// address then, and tells its error only once. err is nil if nobody has asked.
type brokenConn struct {
	net.Conn
	remote net.Addr
	err    error
}

func (c brokenConn) RemoteAddr() net.Addr { return c.remote }

func (c brokenConn) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(p)
}

// expectAnswer gives the reader of the answer what b knows about it. A part of
// the answer has ended the wait that began at b.sentAt.
func (b *begunSetup) expectAnswer(reader *headReader, server *responseConn) {
	if reader.src.pushed = b.got; len(b.got) == 0 {
		server.asked = b.sentAt
	}
}

// finishSetup ends the set-up of a tunnel that no event loop finished, and
// carries the tunnel if there is one. Then it calls done.
func (t *tunnel) finishSetup(done func()) {
	t.releaseSetup()
	b := t.begun
	s := b.session
	t.leaveGroup()
	s.tunnel = nil
	opened := s.serve(plainConn(s.conn), func() {
		defer b.fast.release()
		s.connect(connectRequest(*b.fast.out), false, b.fast.out, b)
	})
	switch {
	case opened == nil:
		done()
	case !opened.joinLoop(done):
		opened.serveAlone(done)
	}
}

// joinGroup has a shutdown wait for the tunnel at the end of its time. It
// reports false if that time is over.
func (s *ClientSession) joinGroup() bool {
	if s.cfg.tunnels == nil {
		return true
	}
	s.cfg.tunnels.RLock()
	if !s.stopForce() || s.cfg.force.Err() != nil {
		s.cfg.tunnels.RUnlock()
		return false
	}
	return true
}

// leaveGroup undoes joinGroup once the tunnel is logged.
func (t *tunnel) leaveGroup() {
	if t.group != nil {
		t.group.RUnlock()
		t.group = nil
	}
}

// readyProvider makes a token at once or not at all.
type readyProvider interface {
	readyGrant() (tokenGrant, bool)
}

// readyGrant returns a token if p has what it takes, without waiting for a
// server or a file.
func readyGrant(p TokenProvider) (tokenGrant, bool) {
	if ready, ok := p.(readyProvider); ok {
		return ready.readyGrant()
	}
	return tokenGrant{}, false
}

func (p *CircuitBreakerTokenProvider) readyGrant() (tokenGrant, bool) {
	// Only a provider with a breaker of its own is asked around this one.
	if _, ok := p.inner.(grantProvider); !ok {
		return tokenGrant{}, false
	}
	return readyGrant(p.inner)
}

// readyGrant is the part of grant for a usable service ticket.
func (p *Gokrb5TokenProvider) readyGrant() (tokenGrant, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if p.closed || !p.hasService(now) {
		return tokenGrant{}, false
	}
	if p.tgt.due(now) {
		p.startAttempt(now, false)
	}
	g, err := p.makeGrant(p.service, false)
	return g, err == nil
}
