package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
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
	refresh                         bool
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
		_, _ = p.startAttempt(now, true)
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
				_, _ = p.startAttempt(now, false)
			}
			return p.makeGrant(p.service, false)
		}
		if old.waited || old.generation != p.service.generation {
			return p.makeGrant(p.service, false)
		}
	} else if old != nil && old.waited {
		return tokenGrant{}, errUpstreamRejectedAuth
	}
	a, err := p.startAttempt(now, old != nil)
	if a == nil {
		if refresh {
			return p.makeGrant(p.service, false)
		}
		return tokenGrant{}, err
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

// startAttempt returns the attempt to join, or nil if no work is allowed.
// A missing password with no TGT is a local failure and cannot trip the breaker.
func (p *Gokrb5TokenProvider) startAttempt(now time.Time, challenge bool) (*ticketAttempt, error) {
	if p.flight != nil {
		return p.flight, nil
	}
	g := &p.guard
	g.expire(now)
	refresh := p.hasService(now)
	if refresh && (now.Before(g.refreshAfter) || now.Before(g.openUntil)) {
		return nil, nil
	}
	a := &ticketAttempt{refresh: refresh, spent: g.spent(), done: make(chan struct{})}
	if p.tgt.usable(now) {
		tgt := *p.tgt
		a.tgt = &tgt
	}
	if a.tgt.due(now) || a.tgt.doubt {
		pass := p.passwordFor(a)
		clear(pass)
		if a.missing || a.marked || a.spent {
			if a.tgt == nil || refresh && !challenge {
				return nil, p.refusal(now, a.missing || a.marked, nil)
			}
		}
	}
	if now.Before(g.openUntil) {
		return nil, p.refusal(now, false, nil)
	}
	if g.failures >= g.threshold {
		logBreakerTransition("open", "half-open")
	}
	ctx, cancel := context.WithDeadline(context.Background(), now.Add(30*time.Second))
	a.cancel, p.flight = cancel, a
	go p.acquire(ctx, a)
	return a, nil
}

func (p *Gokrb5TokenProvider) passwordFor(a *ticketAttempt) []byte {
	pass, err := p.readPassword()
	a.missing = err != nil || len(pass) == 0
	a.fingerprint = p.passwordFingerprint(pass)
	a.marked = p.passwordRejected && a.fingerprint == p.rejectedFingerprint
	if p.passwordRejected && !a.marked && !a.missing && !p.correctionLogged {
		slog.Info("password changed; resuming Kerberos logins", "password_source", p.passwordSource())
		p.correctionLogged = true
	}
	return pass
}

func (p *Gokrb5TokenProvider) acquire(ctx context.Context, a *ticketAttempt) {
	defer a.cancel()
	err := p.exchange(ctx, a)
	p.mu.Lock()
	defer p.mu.Unlock()
	defer close(a.done)
	p.flight = nil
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
