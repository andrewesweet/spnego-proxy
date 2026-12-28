package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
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

// The provider lock protects admission and settlement. The KDC exchange
// runs outside it, using a private snapshot of the TGT and password guard.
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
	g := tokenGrant{generation: ticket.generation, waited: waited}
	if ticket.mint != nil {
		ticket.mint.last = p.lastAuth
		token, err := ticket.mint.token(time.Now())
		p.lastAuth = ticket.mint.last
		g.token = token
		return g, err
	}
	cl := client.NewWithPassword(p.user, p.realm, "", p.cfg, p.settings...)
	defer cl.Destroy()
	init, err := spnego.NewNegTokenInitKRB5(cl, ticket.ticket, ticket.part.Key)
	if err != nil {
		return g, err
	}
	// The library chooses its own timestamp on the fallback path. Check
	// our newly created token before publication. Only the library handles
	// the authenticator format and its encryption.
	var mech spnego.KRB5Token
	if err := mech.Unmarshal(init.MechTokenBytes); err != nil {
		return g, err
	}
	if err := mech.APReq.DecryptAuthenticator(ticket.part.Key); err != nil {
		return g, err
	}
	auth := mech.APReq.Authenticator
	stamp := auth.CTime.Truncate(time.Second).Add(time.Duration(auth.Cusec) * time.Microsecond)
	if !stamp.After(p.lastAuth) {
		stamp = p.lastAuth.Add(time.Microsecond)
		auth.CTime = stamp.Truncate(time.Second)
		auth.Cusec = stamp.Nanosecond() / 1000
		mech.APReq, err = messages.NewAPReq(ticket.ticket, ticket.part.Key, auth)
		if err != nil {
			return g, err
		}
		init.MechTokenBytes, err = mech.Marshal()
		if err != nil {
			return g, err
		}
	}
	p.lastAuth = stamp
	token := spnego.SPNEGOToken{Init: true, NegTokenInit: init}
	b, err := token.Marshal()
	g.token = base64.StdEncoding.EncodeToString(b)
	return g, err
}

type ticketAttempt struct {
	lastRealm, lastKDC              string // keep the challenge and proof together
	done                            chan struct{}
	cancel                          context.CancelFunc
	refresh, challenge              bool
	tgt                             *heldTicket
	service                         *serviceTicket
	refusal                         error
	missing, marked, spent          bool
	sent, proof, accepted, rejected bool
	fingerprint                     [32]byte
}

type ticketRefusal struct {
	authError
	response proxyError
}

func kdcConfigurationError(err error) bool {
	var kdc messages.KRBError
	return errors.As(err, &kdc) && (kdc.ErrorCode == 6 || kdc.ErrorCode == 7 || kdc.ErrorCode == 23)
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
	now := time.Now()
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
	now := time.Now()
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
		if old != nil && p.hasService(time.Now()) {
			return p.makeGrant(p.service, true)
		}
		return tokenGrant{}, a.refusal
	}
	return p.makeGrant(a.service, true)
}

// startAttempt returns the attempt to join, or nil to use the held service.
// Start the attempt clock before looking at the password file.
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
	ctx, cancel := context.WithDeadline(context.Background(), now.Add(30*time.Second))
	a.cancel, p.flight = cancel, a
	go p.acquire(ctx, a)
	return a
}

const passwordReadLimit = 5 * time.Second

// A filesystem call may not be cancellable. Leave at most one outstanding
// read per provider. A late result belongs only to its original attempt.
func (p *Gokrb5TokenProvider) attemptPassword(ctx context.Context) []byte {
	if p.passwordFile == "" {
		p.mu.Lock()
		defer p.mu.Unlock()
		return bytes.Clone(p.stdinPassword)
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
			return nil
		}
		p.mu.Lock()
	}
	if p.closed || ctx.Err() != nil {
		p.mu.Unlock()
		return nil
	}
	p.fileDone = make(chan struct{})
	p.mu.Unlock()
	result := make(chan []byte)
	go func(path string) {
		deadline, _ := ctx.Deadline()
		pass, _ := readPasswordFile(path, deadline)
		p.mu.Lock()
		close(p.fileDone)
		p.fileDone = nil
		p.mu.Unlock()
		select {
		case result <- pass:
		case <-ctx.Done():
			clear(pass)
		}
	}(p.passwordFile)
	select {
	case pass := <-result:
		return pass
	case <-ctx.Done():
		return nil
	}
}

// A password read in time counts even if ctx has ended since. The caller
// checks ctx.
func (p *Gokrb5TokenProvider) passwordFor(ctx context.Context, a *ticketAttempt) []byte {
	pass := p.attemptPassword(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		clear(pass)
		a.missing = true
		return nil
	}
	a.missing = len(pass) == 0
	a.fingerprint = p.passwordFingerprint(pass)
	a.marked = p.passwordRejected && a.fingerprint == p.rejectedFingerprint
	if p.passwordRejected && !a.marked && !a.missing {
		p.logCorrection()
	}
	return pass
}

// Check local refusals before the breaker. No proof or breaker failure
// is charged for an attempt that did not reach the exchange.
func (p *Gokrb5TokenProvider) admit(ctx context.Context, a *ticketAttempt) error {
	p.mu.Lock()
	now := time.Now()
	open := now.Before(p.guard.openUntil)
	if open || a.spent && a.tgt == nil {
		if open && (a.tgt != nil || !p.passwordRejected) {
			defer p.mu.Unlock()
			return p.refusal(now, false, nil)
		}
		// Login is already blocked. A missing or rejected password
		// takes precedence, but only check a readily available value.
		p.mu.Unlock()
		quick, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
		defer cancel()
		clear(p.passwordFor(quick, a))
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.refusal(time.Now(), a.missing || a.marked, nil)
	}
	p.mu.Unlock()
	if a.tgt.due(time.Now()) || a.tgt.doubt {
		clear(p.passwordFor(ctx, a))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now = time.Now()
	if (a.missing || a.marked || a.spent) && (a.tgt == nil || a.refresh && !a.challenge) {
		return p.refusal(now, a.missing || a.marked, nil)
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
	now := time.Now()
	p.tgt = a.tgt
	g := &p.guard
	if a.refresh {
		g.refreshAfter = now.Add(g.cooldown)
	}
	if a.rejected {
		p.rejectPassword(a.fingerprint)
	} else if a.accepted {
		p.passwordRejected = false
		clear(p.rejectedFingerprint[:])
		if p.rejectWarnTicker != nil {
			p.rejectWarnTicker.Stop()
		}
	}
	if g.limit != 0 && a.proof && !a.accepted {
		g.proofs++
		g.clearProofs = now.Add(g.pause)
	} else {
		g.expire(now)
	}
	if err != nil {
		if a.sent || a.tgt != nil || !a.missing && !a.marked {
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
		a.refusal = p.refusal(now, !p.tgt.usable(now) && (a.missing || a.marked || a.rejected), err)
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
