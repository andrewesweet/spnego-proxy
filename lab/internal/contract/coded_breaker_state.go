package contract

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func init() {
	for _, c := range []CodedCase{
		{ID: "rule-breaker-no-replacement", Catalogue: "FEAT-RULE-34", Catches: "starts a refresh with login barred and a non-renewable TGT", Run: noReplacement},
		{ID: "rule-breaker-late-change", Catalogue: "FEAT-RULE-36", Catches: "refreshes again or sends the old ticket after a delayed 407", Run: lateChange},
		{ID: "rule-breaker-late-expiry", Catalogue: "FEAT-RULE-36", Catches: "uses an expired ticket or judges an expired challenge as if the request never joined an attempt", Run: lateExpiry},
		{ID: "rule-breaker-replica", Catalogue: "FEAT-RULE-30", Catches: "makes a second distinct proof at the replica or forgets the rejection when the primary has not accepted", Run: replicaRejection},
		{ID: "rule-breaker-doubt", Catalogue: "FEAT-RULE-17", Catches: "forgets doubt about a TGT while login is barred", Run: barredDoubt},
		{ID: "rule-breaker-missing-count", Catalogue: "FEAT-RULE-35", Catches: "treats a failed service request with a TGT but no password as a void", Run: missingCount},
		{ID: "rule-breaker-pause-origin", Catalogue: "FEAT-RULE-31", Catches: "restarts the proof pause after an attempt that adds nothing", Run: pauseOrigin},
		{ID: "rule-breaker-tokenless", Catalogue: "FEAT-RULE-36", Catches: "refreshes after a 407 on a reused connection without a token", Run: tokenlessChallenge},
		{ID: "rule-breaker-tokenless-held", Catalogue: "FEAT-RULE-36", Catches: "charges a 407 without a token to the ticket that an earlier request on the connection used", Run: tokenlessHeld},
	} {
		c.Parallel = true
		registerCoded(c)
	}
}

// Each phase waits for the previous client answer. Count distinct messages
// so a transport copy cannot be mistaken for another login.
type breakerTrial struct {
	k     *env.KDC
	relay *env.KDCProxy
	up    *RecordingUpstream
	p     *env.Proxy
}

func newBreakerTrial(ctx context.Context, lifetime time.Duration) (*breakerTrial, error) {
	k, r, err := startWatchedKDC(ctx, env.KDCOptions{TicketLifetime: lifetime})
	if err != nil {
		return nil, err
	}
	up, err := StartRecordingUpstream()
	if err != nil {
		r.Close()
		k.Stop()
		return nil, notMeasured("start upstream: %w", err)
	}
	return &breakerTrial{k: k, relay: r, up: up}, nil
}

func (b *breakerTrial) close() {
	if b.p != nil {
		b.p.Stop()
	}
	b.up.Close()
	b.relay.Close()
	b.k.Stop()
}

func (b *breakerTrial) start(ctx context.Context, cc *CaseContext, flags ...string) error {
	var err error
	b.p, err = cc.startProxy(ctx, b.k, b.up.Addr, nil, flags...)
	return err
}

func (b *breakerTrial) get(label string, wantOK bool) error {
	n := len(b.up.Requests())
	m, _, err := promiseRequest(b.p.Addr, testGET, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if wantOK {
		return breakerSuccess(m, b.up, n+1, label)
	}
	if m.StatusCode/100 != 5 || len(b.up.Requests()) != n {
		return fmt.Errorf("%s: want local refusal, got %d and %d new upstream requests", label, m.StatusCode, len(b.up.Requests())-n)
	}
	return nil
}

func (b *breakerTrial) password(enabled bool) error {
	value := ""
	if enabled {
		value = b.k.Password + "\n"
	}
	if err := promiseWritePassword(b.k.PasswordFile, value); err != nil {
		return notMeasured("set password file: %w", err)
	}
	return nil
}

func replicaRejection(ctx context.Context, cc *CaseContext) error {
	b, err := newBreakerTrial(ctx, 0)
	if err != nil {
		return err
	}
	defer b.close()
	primary, err := b.k.Script(env.KDCProxyOptions{})
	if err != nil {
		return notMeasured("primary relay: %w", err)
	}
	defer primary.Close()
	conf, err := os.ReadFile(b.k.Krb5Conf)
	if err != nil {
		return notMeasured("read fixture profile: %w", err)
	}
	entry := func(port int) string { return fmt.Sprintf("kdc = %s:%d", net.IPv4(127, 0, 0, 1), port) }
	profile := strings.Replace(string(conf), entry(primary.Port()), entry(b.relay.Port())+"\n primary_"+entry(primary.Port()), 1)
	if profile == string(conf) {
		return notMeasured("no listed KDC to designate as replica")
	}
	if err := os.WriteFile(b.k.Krb5Conf, []byte(profile), 0600); err != nil {
		return notMeasured("write fixture profile: %w", err)
	}
	b.relay.SetProofError(24)
	primary.SetProofError(12)
	if err := b.start(ctx, cc, "-cb-threshold", "10", "-password-tries", "0"); err != nil {
		return err
	}
	if err := b.get("replica rejects", false); err != nil {
		return err
	}
	if n := b.relay.DistinctProofRequests(); n == 0 {
		return notMeasured("no proof was sent to the replica")
	} else if n != 1 {
		return fmt.Errorf("%d distinct proofs reached the replica, want one", n)
	}
	if n := primary.ProofsOnlyHere(b.relay); n > 1 {
		return fmt.Errorf("%d distinct extra proofs at the primary, want at most one", n)
	}
	first, second := countKDC(b.relay), countKDC(primary)
	if err := b.get("same value after rejection", false); err != nil {
		return err
	}
	if err := silentKDC(ctx, b.relay, first, "replica after rejection"); err != nil {
		return err
	}
	return silentKDC(ctx, primary, second, "primary after rejection")
}

func barredDoubt(ctx context.Context, cc *CaseContext) error {
	for _, code := range []int{31, 44} {
		if err := doubtTrial(ctx, cc, code); err != nil {
			return fmt.Errorf("TGS error %d: %w", code, err)
		}
	}
	return nil
}

func doubtTrial(ctx context.Context, cc *CaseContext, code int) error {
	b, err := newBreakerTrial(ctx, 0)
	if err != nil {
		return err
	}
	defer b.close()
	if err := b.start(ctx, cc, "-cb-threshold", "10"); err != nil {
		return err
	}
	b.relay.SetServiceError(code)
	if err := b.get("first service request", false); err != nil {
		return err
	}
	if b.relay.ASGranted() != 1 || b.relay.DistinctTGSRequests() == 0 {
		return fmt.Errorf("expected one TGT and one service request, got %d and %d", b.relay.ASGranted(), b.relay.DistinctTGSRequests())
	}
	if err := b.password(false); err != nil {
		return err
	}
	b.relay.SetServiceError(12)
	before := countKDC(b.relay)
	if err := b.get("login barred", false); err != nil {
		return err
	}
	after := countKDC(b.relay)
	if after.as != before.as {
		return fmt.Errorf("AS request while login barred")
	}
	if err := b.password(true); err != nil {
		return err
	}
	b.relay.SetServiceError(0)
	if err := b.get("login possible again", true); err != nil {
		return err
	}
	if b.relay.ASGranted() < 2 {
		return fmt.Errorf("service granted without a fresh login after doubt and a barred attempt")
	}
	return nil
}

func missingCount(ctx context.Context, cc *CaseContext) error {
	b, err := newBreakerTrial(ctx, 0)
	if err != nil {
		return err
	}
	defer b.close()
	if err := b.start(ctx, cc, "-cb-threshold", "2", "-cb-timeout", "30s"); err != nil {
		return err
	}
	b.relay.SetServiceError(12)
	if err := b.get("initial service failure", false); err != nil {
		return err
	}
	if b.relay.ASGranted() != 1 || b.relay.DistinctTGSRequests() == 0 {
		return notMeasured("no initial TGT and service failure")
	}
	initial := b.relay.DistinctTGSRequests()
	if err := b.password(false); err != nil {
		return err
	}
	if err := b.get("service failure without password", false); err != nil {
		return err
	}
	before := countKDC(b.relay)
	if before.tgs <= initial {
		return fmt.Errorf("no further service request after %d with the held TGT", before.tgs)
	}
	b.relay.SetServiceError(0)
	if err := b.get("open after two failures", false); err != nil {
		return err
	}
	return silentKDC(ctx, b.relay, before, "open breaker")
}

func pauseOrigin(ctx context.Context, cc *CaseContext) error {
	b, err := newBreakerTrial(ctx, 0)
	if err != nil {
		return err
	}
	defer b.close()
	if err := b.start(ctx, cc, "-password-tries", "4", "-password-pause", "5s", "-cb-threshold", "10"); err != nil {
		return err
	}
	b.relay.SetProofError(12)
	if err := b.get("one counted proof", false); err != nil {
		return err
	}
	sent := b.relay.ProofRequests()
	if sent < 1 || sent >= 4 {
		return notMeasured("need a partially used proof budget before the void")
	}
	first := time.Now()
	if err := b.password(false); err != nil {
		return err
	}
	if err := sleepCtx(ctx, 3*time.Second); err != nil {
		return err
	}
	if err := b.get("void between failures", false); err != nil {
		return err
	}
	if err := b.password(true); err != nil {
		return err
	}
	if err := sleepCtx(ctx, time.Until(first.Add(6250*time.Millisecond))); err != nil {
		return err
	}
	// Spend the remainder of the old budget. The next proof must fit
	// only because Z was measured from the raising attempt.
	for b.relay.ProofRequests() < 4 {
		before := b.relay.ProofRequests()
		if err := b.get("proof after Z", false); err != nil {
			return err
		}
		if b.relay.ProofRequests() <= before {
			return fmt.Errorf("no new proof after %d sendings", before)
		}
	}
	if b.relay.ProofRequests()-sent >= 4 {
		return notMeasured("copies used the new budget too")
	}
	b.relay.SetProofError(0)
	if time.Since(first) >= 7*time.Second {
		return notMeasured("missed the interval between the original and extended pauses")
	}
	return b.get("proof after the original count expired", true)
}

// The connection's first request causes the login.
func tokenlessChallenge(ctx context.Context, cc *CaseContext) error {
	return challengeWithoutToken(ctx, cc, false)
}

// Another client has caused the login, so the connection's first request takes
// a ticket that is already held. A 407 to that request itself would cause a
// refresh.
func tokenlessHeld(ctx context.Context, cc *CaseContext) error {
	return challengeWithoutToken(ctx, cc, true)
}

func challengeWithoutToken(ctx context.Context, cc *CaseContext, held bool) error {
	b, err := newBreakerTrial(ctx, 0)
	if err != nil {
		return err
	}
	defer b.close()
	var challenge atomic.Bool
	b.up.OnRequest = func(*Message) []byte {
		if challenge.Load() {
			return promise407Response()
		}
		return nil
	}
	if err := b.start(ctx, cc); err != nil {
		return err
	}
	earlier := 0
	if held {
		if err := b.get("login for another client", true); err != nil {
			return err
		}
		earlier = 1
		// Within 1 s of the end of the login nothing is decided for a 407.
		if err := sleepCtx(ctx, attemptSettled); err != nil {
			return err
		}
	}
	c, err := dialRuleProxy(ctx, b.p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	var before kdcCount
	var conns int
	for i := 0; i < 2; i++ {
		if _, err := io.WriteString(c, testGET); err != nil {
			return err
		}
		m, err := ReadResponse(br, false)
		if err != nil {
			return err
		}
		if i == 0 {
			if err := breakerSuccess(m, b.up, earlier+1, "warm connection"); err != nil {
				return err
			}
			before, conns = countKDC(b.relay), b.up.Connections()
			if err := sleepCtx(ctx, 1250*time.Millisecond); err != nil {
				return err
			}
			challenge.Store(true)
		} else if err := promiseCheck407Refusal(m, "tokenless GET"); err != nil {
			return err
		}
	}
	reqs := b.up.Requests()[earlier:]
	if len(reqs) != 2 || b.up.Connections() != conns || len(reqs[0].Values("Proxy-Authorization")) != 1 || len(reqs[1].Values("Proxy-Authorization")) != 0 {
		return fmt.Errorf("second GET must reuse the authenticated connection without a token")
	}
	return silentKDC(ctx, b.relay, before, "407 on tokenless GET")
}

// Give the service ticket a later start than the TGT. At 31 s the TGT
// is due but even a proxy retiring tickets a sixth early holds the service
// ticket. No replacement is possible.
func noReplacement(ctx context.Context, cc *CaseContext) error {
	return dueTicket(ctx, cc, false)
}

func dueTicket(ctx context.Context, cc *CaseContext, fifo bool) error {
	b, err := newBreakerTrial(ctx, 36*time.Second)
	if err != nil {
		return err
	}
	defer b.close()
	if err := breakerKadmin(ctx, b.k, "modprinc -allow_renewable "+b.k.User); err != nil {
		return notMeasured("make TGT non-renewable: %w", err)
	}
	b.relay.SetServiceError(12)
	if err := b.start(ctx, cc, "-cb-threshold", "10"); err != nil {
		return err
	}
	start := time.Now()
	if err := b.get("TGT only", false); err != nil {
		return err
	}
	if b.relay.ASGranted() != 1 {
		return notMeasured("need one TGT")
	}
	since := time.Now()
	b.relay.SetServiceError(0)
	if err := sleepCtx(ctx, 24*time.Second); err != nil {
		return err
	}
	if err := b.get("younger service ticket", true); err != nil {
		return err
	}
	if fifo {
		if err := b.installFIFO(); err != nil {
			return err
		}
	} else if err := b.password(false); err != nil {
		return err
	}
	before := countKDC(b.relay)
	if err := sleepCtx(ctx, time.Until(since.Add(31*time.Second))); err != nil {
		return err
	}
	if time.Since(start) > 32*time.Second {
		return notMeasured("missed ticket overlap")
	}
	if fifo {
		return b.forwardWithFIFO()
	}
	if err := b.get("held ticket without replacement", true); err != nil {
		return err
	}
	return silentKDC(ctx, b.relay, before, "neither renewal nor login possible")
}

func lateChange(ctx context.Context, cc *CaseContext) error {
	return delayedChallenge(ctx, cc, false, false)
}
func lateExpiry(ctx context.Context, cc *CaseContext) error {
	if err := delayedChallenge(ctx, cc, true, true); err != nil {
		return fmt.Errorf("cold: %w", err)
	}
	return delayedChallenge(ctx, cc, true, false)
}

// Hold the first CONNECT at the upstream. Either another challenge
// replaces the ticket in the meantime or the service ticket ends.
func delayedChallenge(ctx context.Context, cc *CaseContext, expiry, cold bool) error {
	b, err := newBreakerTrial(ctx, 0)
	if err != nil {
		return err
	}
	defer b.close()
	if expiry {
		if err := breakerKadmin(ctx, b.k, "modprinc -maxlife 6s "+b.k.SPN); err != nil {
			return notMeasured("short service life: %w", err)
		}
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var seen atomic.Int32
	b.up.OnRequest = func(req *Message) []byte {
		if req.Method != "CONNECT" {
			return nil
		}
		n := seen.Add(1)
		if n == 1 {
			close(entered)
			<-release
			return promise407Response()
		}
		if n == 2 && !expiry {
			return promise407Response()
		}
		return []byte("HTTP/1.1 200 OK\r\n\r\n")
	}
	if err := b.start(ctx, cc, "-cb-timeout", "2s"); err != nil {
		return err
	}
	if !cold {
		if err := b.get("prime ticket", true); err != nil {
			return err
		}
		if err := sleepCtx(ctx, 1250*time.Millisecond); err != nil {
			return err
		}
	}
	req := directConnectRequest("example.com:443")
	c, err := dialRuleProxy(ctx, b.p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	_ = c.SetDeadline(time.Now().Add(25 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		return err
	}
	select {
	case <-entered:
	case <-time.After(8 * time.Second):
		return fmt.Errorf("first CONNECT did not arrive")
	}
	if expiry {
		if err := sleepCtx(ctx, 7250*time.Millisecond); err != nil {
			return err
		}
	} else {
		m, _, err := promiseRequest(b.p.Addr, req, 10*time.Second)
		if err != nil {
			return err
		}
		if m.StatusCode != 200 || b.relay.ServiceGranted() != 2 || seen.Load() != 3 {
			return fmt.Errorf("parallel CONNECT did not replace the ticket and retry: status %d, grants %d, CONNECTs %d", m.StatusCode, b.relay.ServiceGranted(), seen.Load())
		}
		// Let C expire so only the ticket identity prevents a new refresh.
		if err := sleepCtx(ctx, 3200*time.Millisecond); err != nil {
			return err
		}
	}
	before := countKDC(b.relay)
	unblock()
	m, err := ReadResponse(bufio.NewReader(c), true)
	if err != nil {
		return err
	}
	if cold {
		if err := promiseCheck407Refusal(m, "ticket expired after the request joined an attempt"); err != nil {
			return err
		}
		if seen.Load() != 1 {
			return fmt.Errorf("repeated CONNECT after expiry during initial attempt")
		}
		return silentKDC(ctx, b.relay, before, "cold request after expiry")
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("delayed 407: got %d, want successful retry", m.StatusCode)
	}
	if !expiry {
		if err := silentKDC(ctx, b.relay, before, "ticket already replaced"); err != nil {
			return err
		}
	} else if b.relay.ServiceGranted() != 2 {
		return fmt.Errorf("want a fresh service grant after expiry, got %d grants in all", b.relay.ServiceGranted())
	}
	book := newTokenBook(b.k)
	var tickets []string
	for _, r := range b.up.Requests() {
		if r.Method == "CONNECT" {
			tok, err := book.read(r.Joined("Proxy-Authorization"), fmt.Sprintf("CONNECT %d", len(tickets)+1))
			if err != nil {
				return err
			}
			tickets = append(tickets, tok.Ticket)
		}
	}
	if expiry {
		if len(tickets) != 2 || tickets[0] == tickets[1] {
			return fmt.Errorf("retry needs a different ticket after expiry")
		}
	} else if len(tickets) != 4 || tickets[0] != tickets[1] || tickets[1] == tickets[2] || tickets[2] != tickets[3] {
		return fmt.Errorf("want the original ticket twice and the replacement twice, saw %d CONNECTs", len(tickets))
	}
	return nil
}
