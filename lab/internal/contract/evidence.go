package contract

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
	"github.com/andrewesweet/spnego-proxy/lab/verifier"
)

type tokenBook struct {
	k    *env.KDC
	seen map[string]string
}

func newTokenBook(k *env.KDC) *tokenBook {
	return &tokenBook{k: k, seen: make(map[string]string)}
}

// A server treats two authenticators with the same time as a replay.
func (b *tokenBook) read(auth, where string) (verifier.Token, error) {
	tok, err := verifyNegotiateHeader(b.k, auth, where)
	if err != nil {
		return verifier.Token{}, err
	}
	t, err := env.InspectToken(b.k, tok)
	if err != nil {
		return t, notMeasured("%s: %w", where, err)
	}
	pair := fmt.Sprintf("%s.%06d", t.CTime, t.CUSec)
	if other, ok := b.seen[pair]; ok {
		return t, fmt.Errorf("%s: the authenticator has the time %s, as in %s; want a new authenticator in every token", where, pair, other)
	}
	b.seen[pair] = where
	return t, nil
}

// The KDC logs every packet but not a copy it answers from its cache.
func startWatchedKDC(ctx context.Context, opts env.KDCOptions) (*env.KDC, *env.KDCProxy, error) {
	k, err := env.StartKDCWithOptions(ctx, opts)
	if err != nil {
		return nil, nil, notMeasured("start the KDC: %w", err)
	}
	relay, err := k.Script(env.KDCProxyOptions{})
	if err != nil {
		_ = k.Stop()
		return nil, nil, notMeasured("start the relay of the KDC: %w", err)
	}
	return k, relay, nil
}

type kdcCount struct{ as, proofs, tgs int }

func countKDC(relay *env.KDCProxy) kdcCount {
	return kdcCount{relay.DistinctASRequests(), relay.DistinctProofRequests(), relay.DistinctTGSRequests()}
}

func oneLogin(relay *env.KDCProxy, before kdcCount, what string) (kdcCount, error) {
	now := countKDC(relay)
	if n := now.proofs - before.proofs; n != 1 {
		return now, fmt.Errorf("%s: %d different proofs reached the KDC, want 1 for one login (and %d AS requests in all)", what, n, now.as-before.as)
	}
	return now, nil
}

func silentKDC(ctx context.Context, relay *env.KDCProxy, before kdcCount, what string) error {
	if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
		return err
	}
	if now := countKDC(relay); now != before {
		return fmt.Errorf("%s: the proxy asked the KDC: %d AS request(s), %d of them with a new proof, and %d TGS request(s), want none",
			what, now.as-before.as, now.proofs-before.proofs, now.tgs-before.tgs)
	}
	return nil
}

const quickKDC = 40 * time.Millisecond

func newTicketGranted(ctx context.Context, relay *env.KDCProxy, since time.Time, limit time.Duration, what string, tried, granted func() bool) error {
	deadline := time.Now().Add(limit)
	for !granted() {
		if time.Now().After(deadline) {
			err := fmt.Errorf("%s: no new ticket within %s", what, limit)
			if slow := relay.SlowestAnswer(since); slow > quickKDC && tried() {
				return notMeasured("%w; the KDC took %s for an answer, and the proxy may give up on a slow one", err, slow.Round(time.Millisecond))
			}
			return err
		}
		if err := sleepCtx(ctx, 10*time.Millisecond); err != nil {
			return errors.Join(err, fmt.Errorf("%s: interrupted", what))
		}
	}
	return nil
}

const fileSettled = 1200 * time.Millisecond

const attemptSettled = 1200 * time.Millisecond

const probeRoom = 300 * time.Millisecond

func provablyEarly(limit time.Time) func(error) error {
	return provablyEarlyAt(limit, time.Now)
}

func provablyEarlyAt(limit time.Time, seen func() time.Time) func(error) error {
	return func(err error) error {
		if late := seen().Sub(limit); late > 0 {
			return notMeasured("%w; but this was %s after the last moment that the case can judge", err, late.Round(time.Millisecond))
		}
		return err
	}
}

func twoTransmissions(book *tokenBook, reqs []*Message, target, what string) ([2]verifier.Token, error) {
	var tokens [2]verifier.Token
	n := 0
	for _, r := range reqs {
		if r.Method != "CONNECT" {
			continue
		}
		n++
		if n > len(tokens) {
			continue
		}
		if !ptSameTarget(r.Target, target) {
			return tokens, fmt.Errorf("%s: transmission %d has the target %q, want %q", what, n, r.Target, target)
		}
		t, err := book.read(r.Joined("Proxy-Authorization"), fmt.Sprintf("%s: transmission %d", what, n))
		if err != nil {
			return tokens, err
		}
		tokens[n-1] = t
	}
	if n != len(tokens) {
		return tokens, fmt.Errorf("%s: reached the upstream %d time(s), want 2 (the first try and one second try with a new token)", what, n)
	}
	return tokens, nil
}
