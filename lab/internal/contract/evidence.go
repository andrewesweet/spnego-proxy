package contract

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
	"github.com/andrewesweet/spnego-proxy/lab/verifier"
)

// tokenBook checks the tokens that one proxy process sends to the upstream.
type tokenBook struct {
	k    *env.KDC
	seen map[string]string // the time of an authenticator, and where it was seen
}

func newTokenBook(k *env.KDC) *tokenBook {
	return &tokenBook{k: k, seen: make(map[string]string)}
}

// read verifies a Proxy-Authorization value. It fails if an earlier token had
// an authenticator with the same time, which a server takes for a replay
// (BREAKER-11). Two such tokens can still look different.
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

// startWatchedKDC starts a KDC with a relay in front of it. The relay counts
// different messages. The log of the KDC has a line for every packet, and none
// for a copy that it answers from its cache.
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

// kdcCount is how many different messages of each kind a relay has seen. A
// login is one proof, whether or not the proxy asks without a proof first, and
// whether or not it sends copies.
type kdcCount struct{ as, proofs, tgs int }

func countKDC(relay *env.KDCProxy) kdcCount {
	return kdcCount{relay.DistinctASRequests(), relay.DistinctProofRequests(), relay.DistinctTGSRequests()}
}

// oneLogin checks that one login was made since before, and returns the new
// count.
func oneLogin(relay *env.KDCProxy, before kdcCount, what string) (kdcCount, error) {
	now := countKDC(relay)
	if n := now.proofs - before.proofs; n != 1 {
		return now, fmt.Errorf("%s: %d different proofs reached the KDC, want 1 for one login (and %d AS requests in all)", what, n, now.as-before.as)
	}
	return now, nil
}

// silentKDC checks that the proxy sends the KDC nothing new.
func silentKDC(ctx context.Context, relay *env.KDCProxy, before kdcCount, what string) error {
	// A request that a client has not waited for needs time to get there.
	if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
		return err
	}
	if now := countKDC(relay); now != before {
		return fmt.Errorf("%s: the proxy asked the KDC: %d AS request(s), %d of them with a new proof, and %d TGS request(s), want none",
			what, now.as-before.as, now.proofs-before.proofs, now.tgs-before.tgs)
	}
	return nil
}

// quickKDC is how fast the KDC of the lab must answer before a login that the
// proxy ended early counts against it. The shortest limit of a correct proxy
// that the referee knows is 75 ms.
const quickKDC = 40 * time.Millisecond

// newTicketGranted waits until a condition about the KDC holds, for a refresh
// that the rules demand. The proxy may end a refresh early if the KDC is
// silent, so a miss with a slow KDC is not measured, if the proxy has tried.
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

// fileSettled is how long a change of the password file must be old before a
// case judges by it. Within 1 s both values are accepted (BREAKER-1, 5).
const fileSettled = 1200 * time.Millisecond

// attemptSettled is how long after an attempt a case waits before it judges by
// its end. Within 1 s both sides of the end are accepted (BREAKER-1, 16).
const attemptSettled = 1200 * time.Millisecond

// probeRoom is how long before the last moment that is provably too early a
// case sends its probe.
const probeRoom = 300 * time.Millisecond

// provablyEarly returns a function for what a proxy did wrong before a time. If
// the time has passed when the case sees it, the case was too slow to know.
func provablyEarly(limit time.Time) func(error) error {
	return provablyEarlyAt(limit, time.Now)
}

// provablyEarlyAt does the same for something that has a time of its own.
func provablyEarlyAt(limit time.Time, seen func() time.Time) func(error) error {
	return func(err error) error {
		if late := seen().Sub(limit); late > 0 {
			return notMeasured("%w; but this was %s after the last moment that the case can judge", err, late.Round(time.Millisecond))
		}
		return err
	}
}

// twoTransmissions checks a CONNECT that met a 407: the upstream must have got
// it exactly twice, for the same target, and with two tokens (TUNNEL-4, 7).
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
