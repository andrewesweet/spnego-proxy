package proxy

import (
	"net"
	"time"
)

type begunSetup struct {
	start       time.Time
	grant       tokenGrant
	dialing     time.Time
	dialErr     error
	peer        net.Conn
	sent        bool
	sentAt      time.Time
	sendErr     error
	answerStart []byte
}

// brokenConn remembers a failed connection's error because the kernel reports it only once.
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

func (b *begunSetup) expectAnswer(reader *headReader, server *responseConn) {
	if reader.src.pushed = b.answerStart; len(b.answerStart) == 0 {
		server.waitBegan = b.sentAt
	}
}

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

func (t *tunnel) leaveGroup() {
	if t.group != nil {
		t.group.RUnlock()
		t.group = nil
	}
}

type readyProvider interface {
	readyGrant() (tokenGrant, bool)
}

func readyGrant(p TokenProvider) (tokenGrant, bool) {
	if ready, ok := p.(readyProvider); ok {
		return ready.readyGrant()
	}
	return tokenGrant{}, false
}

func (p *CircuitBreakerTokenProvider) readyGrant() (tokenGrant, bool) {
	if _, ok := p.inner.(grantProvider); !ok {
		return tokenGrant{}, false
	}
	return readyGrant(p.inner)
}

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
