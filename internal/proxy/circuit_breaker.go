package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	gobreaker "github.com/sony/gobreaker/v2"
)

// Default circuit breaker settings.
const (
	// CBConsecutiveFailures is the number of consecutive GetToken failures
	// before the circuit opens. Three failures avoids tripping on a single
	// transient error while still reacting quickly to broken credentials.
	CBConsecutiveFailures = 3

	// CBTimeout is how long the circuit stays open before allowing a single
	// probe request (half-open state). 30 seconds gives the operator time
	// to notice logs and act (e.g. kinit) without holding the circuit open
	// so long that recovery is delayed.
	CBTimeout = 30 * time.Second
)

// CircuitBreakerTokenProvider wraps a TokenProvider with a circuit breaker
// to reduce account-lockout risk from repeated authentication failures.
// Calls admitted before the circuit opens and background provider logins
// remain outside its rejection policy.
type CircuitBreakerTokenProvider struct {
	inner     TokenProvider
	cb        *gobreaker.CircuitBreaker[string]
	threshold uint32
	openUntil time.Time

	// One cache acquisition may run. Waiters share failures, but a
	// successful token belongs only to the caller that requested it.
	mu     sync.Mutex
	flight *cacheFlight
}

type cacheFlight struct {
	done  chan struct{}
	token string
	err   error
}

// NewCircuitBreakerTokenProvider wraps the given TokenProvider with a circuit
// breaker. When threshold consecutive GetToken calls fail, the circuit opens
// and immediately rejects further attempts for timeout. After the timeout, a
// single probe request is allowed through (half-open); if it succeeds the
// circuit closes, otherwise it reopens.
func NewCircuitBreakerTokenProvider(inner TokenProvider, threshold uint32, timeout time.Duration) *CircuitBreakerTokenProvider {
	if p, ok := inner.(*Gokrb5TokenProvider); ok {
		// Password mode counts KDC attempts, not token requests.
		p.guard.threshold, p.guard.cooldown = threshold, timeout
	}
	p := &CircuitBreakerTokenProvider{inner: inner, threshold: threshold}
	settings := gobreaker.Settings{
		Name:        "spnego-token",
		MaxRequests: 1,
		Timeout:     timeout,
		ReadyToTrip: func(counts gobreaker.Counts) bool {
			return counts.ConsecutiveFailures >= threshold
		},
		OnStateChange: func(_ string, from gobreaker.State, to gobreaker.State) {
			if to == gobreaker.StateOpen {
				p.mu.Lock()
				p.openUntil = time.Now().Add(timeout)
				p.mu.Unlock()
			}
			logBreakerTransition(from.String(), to.String())
		},
	}
	p.cb = gobreaker.NewCircuitBreaker[string](settings)
	return p
}

// newCircuitBreakerTokenProvider is the internal constructor that accepts
// explicit gobreaker.Settings, used by tests to override timeouts.
func newCircuitBreakerTokenProvider(inner TokenProvider, settings gobreaker.Settings, threshold uint32) *CircuitBreakerTokenProvider {
	cb := gobreaker.NewCircuitBreaker[string](settings)
	return &CircuitBreakerTokenProvider{inner: inner, cb: cb, threshold: threshold}
}

// CircuitBreakerError indicates that the circuit breaker rejected a request.
// The Unwrap method returns the underlying gobreaker sentinel so callers can
// further distinguish open vs half-open states with errors.Is if needed.
type CircuitBreakerError struct{ authError }

func (p *CircuitBreakerTokenProvider) grant(ctx context.Context, old *tokenGrant) (tokenGrant, error) {
	if provider, ok := p.inner.(grantProvider); ok {
		return provider.grant(ctx, old)
	}
	token, err := p.cacheToken(ctx)
	if ctx.Err() != nil {
		return tokenGrant{}, ctx.Err()
	}
	if err != nil {
		pe := tokenErrorToProxyError(err)
		p.mu.Lock()
		if p.openUntil.After(pe.retryAt) {
			pe.retryAt = p.openUntil
		}
		p.mu.Unlock()
		return tokenGrant{}, &ticketRefusal{authError{msg: err.Error(), cause: err}, *pe}
	}
	return tokenGrant{token: token}, nil
}

func (p *CircuitBreakerTokenProvider) rejected(old tokenGrant) {
	refreshAfterRejection(p.inner, old)
}

// GetToken requests a fresh token subject to the credential provider’s breaker.
func (p *CircuitBreakerTokenProvider) GetToken() (string, error) {
	if provider, ok := p.inner.(grantProvider); ok {
		g, err := provider.grant(context.Background(), nil)
		return g.token, err
	}
	return p.cacheToken(context.Background())
}

// When a cache lookup succeeds, the followers use the now populated
// cache to obtain their own authenticators. A waiter leaving does not
// cancel the lookup or change the breaker count.
func (p *CircuitBreakerTokenProvider) cacheToken(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		p.mu.Lock()
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			return "", err
		}
		a := p.flight
		leader := a == nil
		if leader {
			a = &cacheFlight{done: make(chan struct{})}
			p.flight = a
			go func() {
				a.token, a.err = p.lookup()
				p.mu.Lock()
				p.flight = nil
				close(a.done)
				p.mu.Unlock()
			}()
		}
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-a.done:
			if leader || a.err != nil {
				return a.token, a.err
			}
		}
	}
}

func (p *CircuitBreakerTokenProvider) lookup() (string, error) {
	token, err := p.cb.Execute(func() (string, error) {
		return p.inner.GetToken()
	})
	if err != nil {
		var msg string
		switch {
		case errors.Is(err, gobreaker.ErrOpenState):
			msg = fmt.Sprintf("circuit breaker open: token acquisition disabled after %d consecutive failures", p.threshold)
		case errors.Is(err, gobreaker.ErrTooManyRequests):
			msg = "circuit breaker half-open: probe in progress, rejecting concurrent request"
		default:
			return "", err
		}
		return "", &CircuitBreakerError{authError{msg: msg, cause: err}}
	}
	return token, nil
}

// Close delegates to the wrapped provider.
func (p *CircuitBreakerTokenProvider) Close() error {
	return p.inner.Close()
}

func logBreakerTransition(from, to string) {
	slog.Warn("circuit breaker state change", "name", "spnego-token", "from", from, "to", to)
}
