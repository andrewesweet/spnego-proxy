package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/messages"
)

type tokenGrant struct {
	token      string
	generation uint64
	waited     bool
}

type grantProvider interface {
	grant(context.Context, *tokenGrant) (tokenGrant, error)
	rejected(tokenGrant)
}

func getGrant(ctx context.Context, p TokenProvider, old *tokenGrant) (tokenGrant, error) {
	if provider, ok := p.(grantProvider); ok {
		return provider.grant(ctx, old)
	}
	token, err := p.GetToken()
	return tokenGrant{token: token}, err
}

func refreshAfterRejection(p TokenProvider, old tokenGrant) {
	if provider, ok := p.(grantProvider); ok {
		provider.rejected(old)
	}
}

type ticketGuard struct {
	threshold, limit                     uint32
	failures, proofs                     uint32
	cooldown, pause                      time.Duration
	openUntil, refreshAfter, clearProofs time.Time
}

type heldTicket struct {
	ticket messages.Ticket
	part   messages.EncKDCRepPart
	doubt  bool
}

func (t *heldTicket) usable(now time.Time) bool {
	return t != nil && now.Before(t.part.EndTime)
}

func (t *heldTicket) due(now time.Time) bool {
	return !t.usable(now) || !now.Before(tgtRefreshDeadline(t.part))
}

type serviceTicket struct {
	heldTicket
	generation uint64
	mint       *tokenMint
}

func (p *Gokrb5TokenProvider) makeGrant(ticket *serviceTicket, waited bool) (_ tokenGrant, err error) {
	defer recoverKDCReply(&err)
	now := p.now()
	token, err := ticket.mint.token(now, p.stamps.next(now.Unix()))
	return tokenGrant{token: token, generation: ticket.generation, waited: waited}, err
}

const microsecondsPerSecond = 1_000_000

// stampSequence chooses the microseconds of each authenticator. A service may
// take a second one with the same second and microsecond for a replay (RFC 4120
// §3.2.3). The second always follows the wall clock, or the service would
// refuse the token for clock skew once a wrong clock is set right. So the
// microseconds are a number and not the time. Between two backward steps of the
// clock no second returns, so each second starts from the same number. After a
// backward step a second may return, and numbers start above all that were used
// before, until the clock has passed the last second that was used before. A
// random start keeps processes that share an account apart.
type stampSequence struct {
	start   int
	second  int64
	latest  int64
	base    int
	number  int
	highest int
}

func (s *stampSequence) next(second int64) int {
	if second < s.second {
		s.latest, s.base = max(s.latest, s.second), s.highest
	}
	if second != s.second {
		s.second, s.number = second, 0
		if second <= s.latest {
			s.number = s.base
		}
	}
	number := s.number
	s.number++
	s.highest = max(s.highest, s.number)
	return (s.start + number) % microsecondsPerSecond
}

func (p *Gokrb5TokenProvider) now() time.Time {
	if p.clock != nil {
		return p.clock()
	}
	return time.Now()
}

type ticketAttempt struct {
	lastRealm, lastKDC string
	done               chan struct{}
	cancel             context.CancelFunc
	refresh, challenge bool
	tgt                *heldTicket
	service            *serviceTicket
	refusal            error
	password           passwordVerdict
	spent, sent, proof bool
	fingerprint        [32]byte
}

type passwordVerdict int

const (
	passwordUnknown passwordVerdict = iota
	passwordMissing
	passwordRejectedBefore
	passwordRejectedNow
	passwordAccepted
)

func (v passwordVerdict) barsLogin() bool {
	return v == passwordMissing || v == passwordRejectedBefore
}

type ticketRefusal struct {
	authError
	response proxyError
}

func kdcConfigurationError(err error) bool {
	var kdc messages.KRBError
	return errors.As(err, &kdc) && (kdc.ErrorCode == errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN ||
		kdc.ErrorCode == errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN || kdc.ErrorCode == errorcode.KDC_ERR_KEY_EXPIRED)
}

func (p *Gokrb5TokenProvider) refusal(now time.Time, local bool, err error) error {
	g := &p.guard
	pe := *errNegotiationFailure
	config := kdcConfigurationError(err)
	switch {
	case local || config:
		if local || !p.tgt.usable(now) {
			pe = *errCredentialFailure
		}
		pe.statusCode, pe.errorType = http.StatusInternalServerError, "proxy_configuration_error"
	default:
		if now.Before(g.openUntil) && err == nil {
			pe = *errCircuitBreakerOpen
			err = errors.New("circuit breaker open")
		}
		pe.statusCode, pe.retryAt = http.StatusServiceUnavailable, now
		if g.openUntil.After(pe.retryAt) {
			pe.retryAt = g.openUntil
		}
		if !p.tgt.usable(now) && g.spent() && g.clearProofs.After(pe.retryAt) {
			pe.retryAt = g.clearProofs
		}
	}
	if err == nil {
		err = errors.New("password login unavailable")
	}
	return &ticketRefusal{authError{msg: fmt.Sprintf("could not obtain Kerberos ticket: %v", err), cause: err}, pe}
}

func (g *ticketGuard) spent() bool { return g.limit > 0 && g.proofs >= g.limit }

func (g *ticketGuard) expire(now time.Time) {
	if !now.Before(g.clearProofs) {
		g.proofs = 0
	}
}

func (p *Gokrb5TokenProvider) hasService(now time.Time) bool {
	return p.service != nil && p.service.usable(now)
}

func (p *Gokrb5TokenProvider) rejected(old tokenGrant) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if !p.closed && p.hasService(now) && old.generation == p.service.generation && !old.waited {
		p.startAttempt(now, true)
	}
}

func (p *Gokrb5TokenProvider) grant(ctx context.Context, old *tokenGrant) (tokenGrant, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return tokenGrant{}, &CredentialError{authError{msg: "token provider is closed"}}
	}
	now := p.now()
	refresh := p.hasService(now)
	if refresh {
		if old == nil {
			if p.tgt.due(now) {
				p.startAttempt(now, false)
			}
			return p.makeGrant(p.service, false)
		}
		if old.waited || old.generation != p.service.generation {
			return p.makeGrant(p.service, false)
		}
	} else if old != nil && old.waited {
		return tokenGrant{}, errUpstreamRejectedAuth
	}
	a := p.startAttempt(now, old != nil)
	if a == nil {
		return p.makeGrant(p.service, false)
	}
	p.mu.Unlock()
	select {
	case <-ctx.Done():
		p.mu.Lock()
		return tokenGrant{}, ctx.Err()
	case <-a.done:
		p.mu.Lock()
	}
	if p.closed {
		return tokenGrant{}, errors.New("token provider is closed")
	}
	if a.refusal != nil {
		if old != nil && p.hasService(p.now()) {
			return p.makeGrant(p.service, true)
		}
		return tokenGrant{}, a.refusal
	}
	return p.makeGrant(a.service, true)
}

func (p *Gokrb5TokenProvider) startAttempt(now time.Time, challenge bool) *ticketAttempt {
	if p.flight != nil {
		return p.flight
	}
	g := &p.guard
	g.expire(now)
	refresh := p.hasService(now)
	if refresh && (now.Before(g.refreshAfter) || now.Before(g.openUntil)) {
		return nil
	}
	a := &ticketAttempt{refresh: refresh, challenge: challenge, spent: g.spent(), done: make(chan struct{})}
	if p.tgt.usable(now) {
		tgt := *p.tgt
		a.tgt = &tgt
	}
	ctx, cancel := context.WithDeadline(context.Background(), now.Add(attemptTimeout))
	a.cancel, p.flight = cancel, a
	go p.acquire(ctx, a)
	return a
}

const (
	attemptTimeout    = 30 * time.Second
	passwordReadLimit = 5 * time.Second
	passwordGlance    = 10 * time.Millisecond
)

func (p *Gokrb5TokenProvider) attemptPassword(ctx context.Context) ([]byte, error) {
	if p.passwordFile == "" {
		p.mu.Lock()
		defer p.mu.Unlock()
		return bytes.Clone(p.stdinPassword), nil
	}
	ctx, cancel := context.WithTimeout(ctx, passwordReadLimit)
	defer cancel()
	p.mu.Lock()
	for p.fileDone != nil {
		prior := p.fileDone
		p.mu.Unlock()
		select {
		case <-prior:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		p.mu.Lock()
	}
	if p.closed || ctx.Err() != nil {
		p.mu.Unlock()
		return nil, ctx.Err()
	}
	p.fileDone = make(chan struct{})
	p.mu.Unlock()
	type outcome struct {
		pass []byte
		err  error
	}
	result := make(chan outcome)
	go func(path string) {
		deadline, _ := ctx.Deadline()
		pass, err := readPasswordFile(path, deadline)
		p.mu.Lock()
		close(p.fileDone)
		p.fileDone = nil
		p.mu.Unlock()
		select {
		case result <- outcome{pass, err}:
		case <-ctx.Done():
			clear(pass)
		}
	}(p.passwordFile)
	select {
	case r := <-result:
		return r.pass, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *Gokrb5TokenProvider) passwordFor(ctx context.Context, a *ticketAttempt) ([]byte, error) {
	pass, err := p.attemptPassword(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		clear(pass)
		a.password = passwordMissing
		return nil, err
	}
	a.fingerprint = p.passwordFingerprint(pass)
	switch {
	case len(pass) == 0:
		a.password = passwordMissing
	case p.passwordRejected && a.fingerprint == p.rejectedFingerprint:
		a.password = passwordRejectedBefore
	default:
		a.password = passwordUnknown
		if p.passwordRejected {
			p.logCorrection()
		}
	}
	return pass, err
}

func (p *Gokrb5TokenProvider) admit(ctx context.Context, a *ticketAttempt) error {
	p.mu.Lock()
	now := p.now()
	open := now.Before(p.guard.openUntil)
	if open || a.spent && a.tgt == nil {
		if a.tgt != nil {
			defer p.mu.Unlock()
			return p.refusal(now, false, nil)
		}
		wait := open && !p.passwordRejected
		p.mu.Unlock()
		quick, cancel := context.WithTimeout(ctx, passwordGlance)
		defer cancel()
		pass, err := p.passwordFor(quick, a)
		clear(pass)
		if wait && isTimeoutError(err) {
			a.password = passwordUnknown
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.refusal(p.now(), a.password.barsLogin(), nil)
	}
	p.mu.Unlock()
	if a.tgt.due(p.now()) || a.tgt.doubt {
		pass, _ := p.passwordFor(ctx, a)
		clear(pass)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now = p.now()
	if (a.password.barsLogin() || a.spent) && (a.tgt == nil || a.refresh && !a.challenge) {
		return p.refusal(now, a.password.barsLogin(), nil)
	}
	if p.guard.failures >= p.guard.threshold {
		logBreakerTransition("open", "half-open")
	}
	return ctx.Err()
}

func (p *Gokrb5TokenProvider) acquire(ctx context.Context, a *ticketAttempt) {
	defer a.cancel()
	refusal := p.admit(ctx, a)
	var err error
	if refusal == nil {
		err = p.exchange(ctx, a)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	defer close(a.done)
	p.flight = nil
	if refusal != nil {
		a.refusal = refusal
		return
	}
	if p.closed {
		return
	}
	now := p.now()
	p.tgt = a.tgt
	g := &p.guard
	if a.refresh {
		g.refreshAfter = now.Add(g.cooldown)
	}
	switch a.password {
	case passwordRejectedNow:
		p.rejectPassword(a.fingerprint)
	case passwordAccepted:
		p.passwordRejected = false
		clear(p.rejectedFingerprint[:])
		if p.rejectWarnTicker != nil {
			p.rejectWarnTicker.Stop()
		}
	}
	if g.limit != 0 && a.proof && a.password != passwordAccepted {
		g.proofs++
		g.clearProofs = now.Add(g.pause)
	} else {
		g.expire(now)
	}
	if err != nil {
		if a.sent || a.tgt != nil || !a.password.barsLogin() {
			from := "half-open"
			if g.failures < g.threshold {
				from = "closed"
				g.failures++
			}
			if g.failures >= g.threshold {
				g.openUntil = now.Add(g.cooldown)
				logBreakerTransition(from, "open")
			}
		}
		a.refusal = p.refusal(now, !p.tgt.usable(now) && (a.password.barsLogin() || a.password == passwordRejectedNow), err)
		return
	}
	if g.failures >= g.threshold {
		logBreakerTransition("half-open", "closed")
	}
	g.failures, g.openUntil = 0, time.Time{}
	p.generation++
	a.service.generation = p.generation
	p.service = a.service
}
