package contract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// Contract cases for the breaker promises adopted for round two
// (FEAT-RULE-30 to FEAT-RULE-36). They judge the rules in
// lab/spec/rules/breaker.md, accepting the Freedom and Undecided clauses with
// a 1 s tolerance.

const (
	promiseL              = 30 * time.Second
	promiseAttemptTimeout = 35 * time.Second // L plus 1 s tolerance and transport time
)

func promiseStartProxy(ctx context.Context, cc *CaseContext, k *env.KDC, upstream string, flags ...string) (*env.Proxy, error) {
	flags = cc.proofLimitOffFlags(ctx, flags)
	p, err := cc.startProxy(ctx, k, upstream, nil, flags...)
	if err != nil {
		return nil, fmt.Errorf("start proxy with flags %v (the new flags -password-tries and -password-pause are required by this rule): %w", flags, err)
	}
	return p, nil
}

func promiseRequest(addr, req string, timeout time.Duration) (*Message, time.Time, error) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, time.Time{}, err
	}
	m, err := ReadResponse(bufio.NewReader(conn), strings.HasPrefix(req, "CONNECT "))
	done := time.Now()
	if err != nil {
		return nil, done, err
	}
	return m, done, nil
}

func promiseRelayProofs(ctx context.Context, relay *env.KDCProxy, label string) (int, error) {
	if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
		return 0, err
	}
	if relay == nil {
		return 0, fmt.Errorf("%s: no KDC relay", label)
	}
	return relay.ProofRequests(), nil
}

func promiseCheckUsedUpRefusal(m *Message, label string) error {
	if m == nil {
		return fmt.Errorf("%s: no response", label)
	}
	if m.StatusCode != 502 {
		return fmt.Errorf("%s: status want 502 for used-up proofs, got %d %q", label, m.StatusCode, string(m.Body))
	}
	if err := checkOwnError(m.Fields, "proxy_internal_error"); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if len(m.Values("Retry-After")) != 0 {
		return fmt.Errorf("%s: Retry-After present (%q), want absent", label, m.Joined("Retry-After"))
	}
	return nil
}

func promiseCheck407Refusal(m *Message, label string) error {
	if m == nil {
		return fmt.Errorf("%s: no response", label)
	}
	if m.StatusCode != 502 {
		return fmt.Errorf("%s: status want 502, got %d %q", label, m.StatusCode, string(m.Body))
	}
	if len(m.Values("Retry-After")) != 0 {
		return fmt.Errorf("%s: Retry-After present (%q), want absent", label, m.Joined("Retry-After"))
	}
	if err := checkReceived407(m.Fields); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	return nil
}

func promiseFreezeKDC(k *env.KDC) (func(), error) {
	pid, err := breakerReadPID(k)
	if err != nil {
		return nil, err
	}
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		return nil, fmt.Errorf("SIGSTOP KDC: %w", err)
	}
	var once sync.Once
	resume := func() { once.Do(func() { _ = syscall.Kill(pid, syscall.SIGCONT) }) }
	return resume, nil
}

func promiseKillKDC(k *env.KDC) error {
	pid, err := breakerReadPID(k)
	if err != nil {
		return err
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("SIGKILL KDC: %w", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return errors.New("KDC process did not exit after SIGKILL")
}

func promise407Response() []byte {
	return []byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n")
}

func promiseMethodCount(reqs []*Message, method string) int {
	n := 0
	for _, r := range reqs {
		if r.Method == method {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------------------
// FEAT-RULE-30 / BREAKER-2 (B1)

func runPromiseBreaker2BurstRejected(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	relay, err := k.Script(env.KDCProxyOptions{})
	if err != nil {
		return err
	}
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, "wrong-burst\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr,
		"-password-file", pw, "-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	resume, err := promiseFreezeKDC(k)
	if err != nil {
		return err
	}
	resumed := false
	defer func() {
		if !resumed {
			resume()
		}
	}()
	const n = 10
	conns := make([]net.Conn, n)
	for i := range conns {
		c, derr := net.DialTimeout("tcp", p.Addr, 3*time.Second)
		if derr != nil {
			for j := 0; j < i; j++ {
				_ = conns[j].Close()
			}
			return fmt.Errorf("pre-dial client %d: %w", i+1, derr)
		}
		conns[i] = c
	}
	defer func() {
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	type result struct {
		m  *Message
		at time.Time
		er error
	}
	results := make([]result, n)
	start := make(chan struct{})
	var wrote, done sync.WaitGroup
	for i := range conns {
		wrote.Add(1)
		done.Add(1)
		go func(i int) {
			defer done.Done()
			<-start
			c := conns[i]
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			if _, werr := io.WriteString(c, testGET); werr != nil {
				wrote.Done()
				results[i].er = fmt.Errorf("write: %w", werr)
				return
			}
			wrote.Done()
			m, rerr := ReadResponse(bufio.NewReader(c), false)
			results[i] = result{m: m, at: time.Now(), er: rerr}
		}(i)
	}
	close(start)
	wrote.Wait()
	if err := sleepCtx(ctx, 800*time.Millisecond); err != nil {
		return err
	}
	resume()
	resumed = true
	finished := make(chan struct{})
	go func() { done.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(12 * time.Second):
		return errors.New("ten parallel requests did not all receive an answer within 12s of the KDC answering")
	}
	var minAt, maxAt time.Time
	for i := range results {
		if results[i].er != nil {
			return fmt.Errorf("request %d: %w", i+1, results[i].er)
		}
		if err := breakerRefusal(results[i].m, up, 0, fmt.Sprintf("burst request %d", i+1)); err != nil {
			return err
		}
		if minAt.IsZero() || results[i].at.Before(minAt) {
			minAt = results[i].at
		}
		if results[i].at.After(maxAt) {
			maxAt = results[i].at
		}
	}
	if spread := maxAt.Sub(minAt); spread > time.Second {
		return fmt.Errorf("ten requests of one failed attempt were refused over %s, want within 1 s of each other", spread.Round(time.Millisecond))
	}
	if err := sleepCtx(ctx, 250*time.Millisecond); err != nil {
		return err
	}
	// Packets may repeat within one exchange: count distinct exchanges at the
	// relay, not lines in the KDC log. One attempt makes at most one distinct
	// proof; a repeated AS request without a proof does not make a new attempt.
	if relay.DistinctASRequests() < 1 {
		return errors.New("ten parallel requests sent no AS exchange to the relay KDC")
	}
	if d := relay.DistinctProofRequests(); d > 1 {
		return fmt.Errorf("ten parallel requests caused %d distinct proof exchange(s), want one attempt (at most 1 distinct proof; repeated packets allowed)", d)
	}
	if tgsDistinct := relay.DistinctTGSRequests(); tgsDistinct != 0 {
		return fmt.Errorf("ten parallel requests caused %d distinct TGS exchange(s), want none after a failed login", tgsDistinct)
	}
	return nil
}

func runPromiseBreaker2SilentDeadline(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, "wrong-silent\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr,
		"-password-file", pw, "-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := promiseFreezeKDC(k); err != nil {
		return err
	}
	// Keep the KDC frozen until all requests have been answered: its answers
	// are held back for the whole attempt.
	defer func() {
		if pid, err := breakerReadPID(k); err == nil {
			_ = syscall.Kill(pid, syscall.SIGCONT)
		}
	}()
	const n = 10
	const lateDelay = 600 * time.Millisecond
	type result struct {
		start time.Time
		m     *Message
		at    time.Time
		er    error
	}
	results := make([]result, n+1)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			t0 := time.Now()
			m, at, rerr := promiseRequest(p.Addr, testGET, 35*time.Second)
			results[i] = result{start: t0, m: m, at: at, er: rerr}
		}(i)
	}
	time.Sleep(lateDelay)
	wg.Add(1)
	go func() {
		defer wg.Done()
		t0 := time.Now()
		m, at, rerr := promiseRequest(p.Addr, testGET, 35*time.Second)
		results[n] = result{start: t0, m: m, at: at, er: rerr}
	}()
	doneCh := make(chan struct{})
	go func() { wg.Wait(); close(doneCh) }()
	select {
	case <-doneCh:
	case <-time.After(36 * time.Second):
		return errors.New("silent KDC: requests did not all receive an answer within 36s")
	}
	_ = start
	for i := range results {
		label := fmt.Sprintf("silent request %d", i+1)
		if i == n {
			label = "late joiner"
		}
		if results[i].er != nil {
			return fmt.Errorf("%s: %w", label, results[i].er)
		}
		if err := breakerRefusal(results[i].m, up, 0, label); err != nil {
			return err
		}
		answered := results[i].at.Sub(results[i].start)
		if answered > 31*time.Second {
			return fmt.Errorf("%s: answered after %s, want within 30s plus 1s tolerance (L)", label, answered.Round(time.Millisecond))
		}
	}
	// Let any queued packets reach the KDC after resume, then confirm no
	// service ticket request was made for these refused requests.
	if pid, err := breakerReadPID(k); err == nil {
		_ = syscall.Kill(pid, syscall.SIGCONT)
	}
	if err := sleepCtx(ctx, 300*time.Millisecond); err != nil {
		return err
	}
	if tgs, err := k.TGSReqs(); err == nil && tgs != 0 {
		return fmt.Errorf("silent KDC: %d TGS_REQ line(s) seen, want 0 for requests that never got a TGT", tgs)
	}
	return nil
}

// runPromiseBreaker3AbandonedLogin is FEAT-RULE-30 for a login whose client
// leaves, and for one whose proof gets no answer.
func runPromiseBreaker3AbandonedLogin(ctx context.Context, cc *CaseContext) error {
	return together(map[string]func() error{
		"client leaves": func() error { return breakerClientLeaves(ctx, cc) },
		"lost answer":   func() error { return breakerOneProof(ctx, cc) },
	})
}

// breakerClientLeaves has a KDC that takes a quarter of a second for each
// answer. The client leaves when its proof is on the way. The login goes on
// (BREAKER-3), so the next request finds a ticket.
func breakerClientLeaves(ctx context.Context, cc *CaseContext) error {
	const delay = 250 * time.Millisecond
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	relay.SetDelay(delay)
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	start := func() (*env.Proxy, error) {
		return promiseStartProxy(ctx, cc, k, up.Addr, "-cb-threshold", "1000", "-cb-timeout", "30s")
	}

	// A proxy may give a KDC up after a time that it chooses. Only one that has
	// waited for such answers with a client that stays is judged.
	first, err := start()
	if err != nil {
		return err
	}
	defer first.Stop()
	m, _, err := promiseRequest(first.Addr, testGET, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("client that stays: %w", err)
	}
	if m.StatusCode != 200 {
		if err := breakerRefusal(m, up, 0, "client that stays"); err != nil {
			return err
		}
		return notMeasured("the proxy does not wait %s for an answer of the KDC: status %d", delay, m.StatusCode)
	}

	if err := breakerSuccess(m, up, 1, "client that stays"); err != nil {
		return err
	}
	second, err := start()
	if err != nil {
		return err
	}
	defer second.Stop()
	before, granted, since := countKDC(relay), relay.ServiceGranted(), time.Now()
	conn, err := dialRuleProxy(ctx, second.Addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, testGET); err != nil {
		return fmt.Errorf("client that leaves: write: %w", err)
	}
	for countKDC(relay).proofs == before.proofs {
		if time.Since(since) > 5*time.Second {
			return notMeasured("no proof reached the KDC within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if relay.ServiceGranted() != granted {
		return notMeasured("the login was over before the client could leave")
	}
	closeRuleReset(conn)
	if err := sleepCtx(ctx, 2*delay+ptTol); err != nil {
		return err
	}
	slow := func(err error) error {
		if err == nil {
			return nil
		}
		if d := relay.SlowestAnswer(since); d > delay+quickKDC {
			return notMeasured("the KDC took %s for an answer: %w", d.Round(time.Millisecond), err)
		}
		return err
	}
	if relay.ServiceGranted() == granted {
		return slow(errors.New("the login ended when its client left: no service ticket was granted for it"))
	}
	after, err := oneLogin(relay, before, "login of the client that left")
	if err != nil {
		return err
	}
	// Give this request its own target. The client that left may also have
	// had its request forwarded, even after the next client arrived.
	const target = "http://example.com/after"
	next := strings.Replace(testGET, "http://example.com/", target, 1)
	m, _, err = promiseRequest(second.Addr, next, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("the next request: %w", err)
	}
	found := 0
	for _, r := range up.Requests() {
		if r.Target == target {
			found++
			if ptExtractNegotiateToken(r.Joined("Proxy-Authorization")) == "" {
				return wireFailure("the next request reached the upstream without a token")
			}
		}
	}
	if m.StatusCode != 200 {
		if err := checkBreakerRefusal(m, "the next request"); err != nil {
			return err
		}
		if found != 0 {
			return wireFailure("the refused request reached the upstream")
		}
		// The KDC may have granted a ticket after the proxy gave up.
		return slow(errors.New("the request after the abandoned login was refused"))
	}
	if found != 1 || string(m.Body) != "OK" {
		return fmt.Errorf("the next request reached the upstream %d times, want one forwarded 200 OK", found)
	}
	return slow(silentKDC(ctx, relay, after, "the request after the login of a client that left"))
}

// breakerOneProof loses the answer to a proof. The attempt has made its one
// proof then (BREAKER-4), and it may only send copies.
func breakerOneProof(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	relay.SetDropProofAnswers(true)
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := promiseStartProxy(ctx, cc, k, up.Addr, "-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	before := countKDC(relay)
	m, _, err := promiseRequest(p.Addr, testGET, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("request with a lost answer: %w", err)
	}
	if err := breakerRefusal(m, up, 0, "request with a lost answer"); err != nil {
		return err
	}
	// Keep observing past the one-second tolerance. A new login after
	// refusal is still a second proof. Copies of the first do not count.
	if err := sleepCtx(ctx, 2*time.Second); err != nil {
		return err
	}
	_, err = oneLogin(relay, before, "request with a lost answer")
	return err
}

// ---------------------------------------------------------------------------
// FEAT-RULE-31 / BREAKER-15 (B2)

func promiseWritePassword(pw, value string) error {
	return os.WriteFile(pw, []byte(value), 0o600)
}

func runPromiseBreaker15Alternating(ctx context.Context, cc *CaseContext) error {
	const tries = 2
	const pause = 8 * time.Second
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	relay, err := k.Script(env.KDCProxyOptions{})
	if err != nil {
		return err
	}
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, "wrong-alt-a\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr,
		"-password-file", pw,
		"-password-tries", fmt.Sprint(tries),
		"-password-pause", pause.String(),
		"-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	baseProof := relay.ProofRequests()
	wrongs := []string{"wrong-alt-a\n", "wrong-alt-b\n"}
	var lastRaiseStart, lastRaiseEnd time.Time
	prevProofs := baseProof
	sent := 0
	usedUpSeen := false
	for i := 0; i < tries+5; i++ {
		if err := promiseWritePassword(pw, wrongs[i%2]); err != nil {
			return err
		}
		tStart := time.Now()
		m, tEnd, err := promiseRequest(p.Addr, testGET, 8*time.Second)
		if err != nil {
			return fmt.Errorf("alternating request %d: %w", i+1, err)
		}
		if err := promiseCheckUsedUpRefusal(m, fmt.Sprintf("alternating request %d", i+1)); err != nil {
			return err
		}
		if got := len(up.Requests()); got != 0 {
			return fmt.Errorf("wrong-password request %d reached upstream (%d request(s))", i+1, got)
		}
		proofs, err := promiseRelayProofs(ctx, relay, fmt.Sprintf("alternating request %d", i+1))
		if err != nil {
			return err
		}
		delta := proofs - prevProofs
		prevProofs = proofs
		if delta > 0 {
			sent += delta
			if sent > tries {
				return fmt.Errorf("alternating requests sent %d proof sending(s) to the relay, want at most -password-tries=%d before the pause", sent, tries)
			}
			lastRaiseStart, lastRaiseEnd = tStart, tEnd
		}
		if delta == 0 {
			if sent != tries {
				return fmt.Errorf("request %d sent no proof after %d proof sending(s) at the relay, want -password-tries=%d before the pause", i+1, sent, tries)
			}
			usedUpSeen = true
			break
		}
	}
	if !usedUpSeen {
		return fmt.Errorf("after %d alternating wrong-password requests the counted proof limit -password-tries=%d was not reached (relay proof arrivals %d)", tries+5, tries, sent)
	}
	if lastRaiseStart.IsZero() {
		return errors.New("no attempt recorded as raising the proof count")
	}
	allProofs := baseProof + tries
	// The attempt cannot have ended before its request was sent, so a proof is
	// provably too early until 1 s before the wait after that.
	earlyLimit := lastRaiseStart.Add(pause - time.Second)
	tooEarly := provablyEarly(earlyLimit)
	proofTooEarly := provablyEarlyAt(earlyLimit, relay.LastProof)
	// Immediately after the counted sendings, no proof may reach the KDC
	// whatever the file holds: wrong values and the right one alike.
	checks := []string{"wrong-alt-c\n", k.Password + "\n", "wrong-alt-d\n", "wrong-alt-a\n"}
	for i, value := range checks {
		if err := promiseWritePassword(pw, value); err != nil {
			return err
		}
		m, _, err := promiseRequest(p.Addr, testGET, 5*time.Second)
		if err != nil {
			return fmt.Errorf("pause request %d: %w", i+1, err)
		}
		if err := promiseCheckUsedUpRefusal(m, fmt.Sprintf("pause request %d", i+1)); err != nil {
			return tooEarly(err)
		}
		if len(up.Requests()) != 0 {
			return tooEarly(fmt.Errorf("pause request %d reached upstream", i+1))
		}
		proofs, err := promiseRelayProofs(ctx, relay, fmt.Sprintf("pause request %d", i+1))
		if err != nil {
			return err
		}
		if proofs != allProofs {
			return proofTooEarly(fmt.Errorf("pause request %d (file %q): proof arrivals at relay changed to %d, want no proof after the %d counted sendings until %s has passed since the attempt end",
				i+1, strings.TrimSpace(value), proofs, tries, pause))
		}
	}
	// Probe again shortly before the last moment that is provably too early.
	nearAt := lastRaiseStart.Add(pause - time.Second - probeRoom)
	if wait := time.Until(nearAt); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	if err := promiseWritePassword(pw, "wrong-alt-late\n"); err != nil {
		return err
	}
	m, _, err := promiseRequest(p.Addr, testGET, 5*time.Second)
	if err != nil {
		return fmt.Errorf("near-end pause request: %w", err)
	}
	if err := promiseCheckUsedUpRefusal(m, "near-end pause request"); err != nil {
		return tooEarly(err)
	}
	proofsProbe, err := promiseRelayProofs(ctx, relay, "near-end pause request")
	if err != nil {
		return err
	}
	if proofsProbe != allProofs {
		return proofTooEarly(fmt.Errorf("near-end pause request: proof arrivals at relay changed to %d (was %d) before %s had passed from the attempt end; a short pause lets a proof through",
			proofsProbe, allProofs, pause))
	}
	// Wait until the pause has certainly passed from the latest possible end.
	if wait := time.Until(lastRaiseEnd.Add(pause + time.Second)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	if err := promiseWritePassword(pw, k.Password+"\n"); err != nil {
		return err
	}
	t0 := time.Now()
	m, _, err = promiseRequest(p.Addr, testGET, 8*time.Second)
	if err != nil {
		return fmt.Errorf("after pause right password: %w", err)
	}
	elapsed := time.Since(t0)
	if err := breakerSuccess(m, up, 1, "after pause right password"); err != nil {
		return err
	}
	if elapsed > 3*time.Second {
		return fmt.Errorf("after pause right password took %s to log in and forward, want at once", elapsed.Round(time.Millisecond))
	}
	proofs, err := promiseRelayProofs(ctx, relay, "after pause right password")
	if err != nil {
		return err
	}
	if proofs <= allProofs {
		return fmt.Errorf("after pause right password did not send an accepted proof to the relay (proof arrivals stayed %d)", proofs)
	}
	return nil
}

func runPromiseBreaker15LostAnswers(ctx context.Context, cc *CaseContext) error {
	const tries = 1
	const pause = 10 * time.Second
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	relay, err := k.Script(env.KDCProxyOptions{DropProofAnswers: true})
	if err != nil {
		return err
	}
	defer relay.Close()
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr,
		"-password-file", pw,
		"-password-tries", fmt.Sprint(tries),
		"-password-pause", pause.String(),
		"-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	baseProof := relay.ProofRequests()
	tStart := time.Now()
	m, tEnd, err := promiseRequest(p.Addr, testGET, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("lost-answer request: %w", err)
	}
	if err := promiseCheckUsedUpRefusal(m, "lost-answer request"); err != nil {
		return err
	}
	if elapsed := tEnd.Sub(tStart); elapsed > promiseL+time.Second {
		return fmt.Errorf("lost-answer request was refused after %s, want within L=30s plus 1s", elapsed.Round(time.Millisecond))
	}
	if len(up.Requests()) != 0 {
		return fmt.Errorf("lost-answer request reached upstream")
	}
	proofs, err := promiseRelayProofs(ctx, relay, "lost answer")
	if err != nil {
		return err
	}
	if sent := proofs - baseProof; sent != tries {
		if sent < tries {
			return fmt.Errorf("lost-answer attempt sent %d proof(s) to the relay, want exactly -password-tries=%d", sent, tries)
		}
		return fmt.Errorf("lost-answer attempt sent %d proof sending(s) to the relay, want exactly -password-tries=%d (copies count and are not allowed past the limit)", sent, tries)
	}
	allProofs := proofs
	// Without an answer the attempt has no record of its end. A request is
	// settled within 1 s of it (BREAKER-2), so it did not end before that.
	earliestEnd := tEnd.Add(-time.Second)
	if earliestEnd.Before(tStart) {
		earliestEnd = tStart
	}
	proofTooEarly := provablyEarlyAt(earliestEnd.Add(pause-time.Second), relay.LastProof)
	// The sending happened even though no answer was read, so the single
	// allowed sending is used up: further requests send no proof, whatever the
	// file holds, until the pause passes.
	for i, value := range []string{"wrong-lost-2\n", k.Password + "\n", "wrong-lost-3\n"} {
		if err := promiseWritePassword(pw, value); err != nil {
			return err
		}
		m, _, err := promiseRequest(p.Addr, testGET, 8*time.Second)
		if err != nil {
			return fmt.Errorf("lost-answer pause request %d: %w", i+1, err)
		}
		if err := promiseCheckUsedUpRefusal(m, fmt.Sprintf("lost-answer pause request %d", i+1)); err != nil {
			return err
		}
		nowProofs, err := promiseRelayProofs(ctx, relay, fmt.Sprintf("lost-answer pause request %d", i+1))
		if err != nil {
			return err
		}
		if nowProofs != allProofs {
			return proofTooEarly(fmt.Errorf("lost-answer pause request %d: sent a new proof before the pause passed (relay proof arrivals %d -> %d); a lost answer still counts its sending",
				i+1, allProofs, nowProofs))
		}
	}
	nearAt := earliestEnd.Add(pause - time.Second - probeRoom)
	if wait := time.Until(nearAt); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	if err := promiseWritePassword(pw, "wrong-lost-late\n"); err != nil {
		return err
	}
	m, _, err = promiseRequest(p.Addr, testGET, 8*time.Second)
	if err != nil {
		return fmt.Errorf("lost-answer near-end request: %w", err)
	}
	if err := promiseCheckUsedUpRefusal(m, "lost-answer near-end request"); err != nil {
		return err
	}
	probeProofs, err := promiseRelayProofs(ctx, relay, "lost-answer near-end request")
	if err != nil {
		return err
	}
	if probeProofs != allProofs {
		return proofTooEarly(fmt.Errorf("lost-answer near-end request: proof arrivals at relay changed to %d (was %d) before %s had passed from the attempt end; a short pause lets a proof through",
			probeProofs, allProofs, pause))
	}
	if wait := time.Until(tEnd.Add(pause + time.Second)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	// The KDC answers again once the pause has passed.
	relay.SetDropProofAnswers(false)
	if err := promiseWritePassword(pw, k.Password+"\n"); err != nil {
		return err
	}
	m, _, err = promiseRequest(p.Addr, testGET, 8*time.Second)
	if err != nil {
		return fmt.Errorf("after lost-answer pause right password: %w", err)
	}
	if err := breakerSuccess(m, up, 1, "after lost-answer pause right password"); err != nil {
		return err
	}
	finalProofs, err := promiseRelayProofs(ctx, relay, "after lost-answer pause")
	if err != nil {
		return err
	}
	if finalProofs <= allProofs {
		return fmt.Errorf("after lost-answer pause the right password did not reach the relay with a proof (arrivals stayed %d)", finalProofs)
	}
	return nil
}

func runPromiseBreaker15AcceptedRefund(ctx context.Context, cc *CaseContext) error {
	const tries = 2
	const pause = 8 * time.Second
	const lifetime = time.Second
	k, err := env.StartKDCWithOptions(ctx, env.KDCOptions{TicketLifetime: lifetime})
	if err != nil {
		return err
	}
	defer k.Stop()
	relay, err := k.Script(env.KDCProxyOptions{})
	if err != nil {
		return err
	}
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	if err := breakerKadmin(ctx, k, "modprinc -allow_tix "+k.SPN); err != nil {
		return fmt.Errorf("disallow service ticket so an accepted proof does not succeed: %w", err)
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr,
		"-password-file", pw,
		"-password-tries", fmt.Sprint(tries),
		"-password-pause", pause.String(),
		"-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	baseProof := relay.ProofRequests()
	// Accepted proof: the KDC grants a TGT, the TGS is disallowed so the
	// attempt still fails. The acceptance must take one off the proof count.
	m, tAcceptedEnd, err := promiseRequest(p.Addr, testGET, 8*time.Second)
	if err != nil {
		return fmt.Errorf("accepted-proof request: %w", err)
	}
	if err := promiseCheckUsedUpRefusal(m, "accepted-proof request"); err != nil {
		return err
	}
	if relay.ASGranted() < 1 {
		return errors.New("accepted-proof request did not obtain an AS grant at the relay KDC")
	}
	acceptedProofs, err := promiseRelayProofs(ctx, relay, "accepted-proof request")
	if err != nil {
		return err
	}
	added := acceptedProofs - baseProof
	if added < 1 {
		return fmt.Errorf("accepted-proof request sent no proof sending to the relay")
	}
	if added > tries {
		return fmt.Errorf("accepted-proof request sent %d proof sending(s), want at most -password-tries=%d", added, tries)
	}
	// Wait for the short TGT to end, but stay well inside the pause of the
	// accepted attempt so its count cannot have timed out.
	if wait := time.Until(tAcceptedEnd.Add(1500 * time.Millisecond)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	// Every copy is one sending and counts. With the acceptance taking one off,
	// the total number of proof arrivals through the following wrong requests
	// until the used-up refusal is M+1; without the refund it is M.
	prev := acceptedProofs
	total := added
	usedUp := false
	wrongs := []string{"wrong-refund-b\n", "wrong-refund-c\n"}
	for i := 0; i < tries+4; i++ {
		if err := promiseWritePassword(pw, wrongs[i%2]); err != nil {
			return err
		}
		m, _, err := promiseRequest(p.Addr, testGET, 8*time.Second)
		if err != nil {
			return fmt.Errorf("post-accept wrong request %d: %w", i+1, err)
		}
		if err := promiseCheckUsedUpRefusal(m, fmt.Sprintf("post-accept wrong request %d", i+1)); err != nil {
			return err
		}
		if len(up.Requests()) != 0 {
			return fmt.Errorf("post-accept wrong request %d reached upstream", i+1)
		}
		cur, err := promiseRelayProofs(ctx, relay, fmt.Sprintf("post-accept wrong request %d", i+1))
		if err != nil {
			return err
		}
		delta := cur - prev
		prev = cur
		if delta > 0 {
			total += delta
			if total > tries+1 {
				return fmt.Errorf("proof arrivals at relay reached %d after one accepted proof and wrong requests, want at most M+1=%d", total, tries+1)
			}
			continue
		}
		if total != tries+1 {
			if total == tries {
				return fmt.Errorf("the accepted proof did not give its place back: %d proof arrivals at the relay in total through one accepted proof and the wrong requests, want M+1=%d", total, tries+1)
			}
			return fmt.Errorf("proof arrivals at relay in total %d, want M+1=%d after one accepted proof", total, tries+1)
		}
		usedUp = true
		break
	}
	if !usedUp {
		return fmt.Errorf("after the accepted proof and %d wrong requests the used-up refusal was not reached (proof arrivals %d, want %d)", tries+4, total, tries+1)
	}
	return nil
}

func runPromiseBreaker15TriesOff(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	relay, err := k.Script(env.KDCProxyOptions{})
	if err != nil {
		return err
	}
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, "wrong-off-a\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr,
		"-password-file", pw,
		"-password-tries", "0",
		"-password-pause", "5s",
		"-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	baseProof := relay.ProofRequests()
	wrongs := []string{"wrong-off-a\n", "wrong-off-b\n"}
	const requests = 6
	prev := baseProof
	for i := 0; i < requests; i++ {
		if err := promiseWritePassword(pw, wrongs[i%2]); err != nil {
			return err
		}
		m, _, err := promiseRequest(p.Addr, testGET, 8*time.Second)
		if err != nil {
			return fmt.Errorf("tries-off request %d: %w", i+1, err)
		}
		if err := promiseCheckUsedUpRefusal(m, fmt.Sprintf("tries-off request %d", i+1)); err != nil {
			return err
		}
		after, err := promiseRelayProofs(ctx, relay, fmt.Sprintf("tries-off request %d", i+1))
		if err != nil {
			return err
		}
		delta := after - prev
		prev = after
		if delta < 1 {
			return fmt.Errorf("-password-tries 0 must switch the proof limit off, but request %d sent no proof (relay proof arrivals stayed %d after %d wrong logins)",
				i+1, after, i+1)
		}
	}
	if err := promiseWritePassword(pw, k.Password+"\n"); err != nil {
		return err
	}
	t0 := time.Now()
	m, _, err := promiseRequest(p.Addr, testGET, 8*time.Second)
	if err != nil {
		return fmt.Errorf("tries-off right password: %w", err)
	}
	if err := breakerSuccess(m, up, 1, "tries-off right password"); err != nil {
		return err
	}
	if elapsed := time.Since(t0); elapsed > 3*time.Second {
		return fmt.Errorf("-password-tries 0: right password after %d wrong proofs took %s, want at once without a pause",
			requests, elapsed.Round(time.Millisecond))
	}
	proofs, err := promiseRelayProofs(ctx, relay, "tries-off final")
	if err != nil {
		return err
	}
	if proofs <= prev {
		return fmt.Errorf("-password-tries 0: right password did not send an accepted proof to the relay (proof arrivals stayed %d)", proofs)
	}
	return nil
}

func runPromiseBreaker15Defaults(ctx context.Context, cc *CaseContext) error {
	code, out, errText, err := runBinary(ctx, cc.Bin, nil, "-h")
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("-h exited %d, want 0; stderr: %s", code, tailLines(errText, 6))
	}
	if out != "" {
		return fmt.Errorf("-h wrote stdout %q, want empty", out)
	}
	if err := checkHelpFlags(errText, []helpFlagCheck{
		{name: "password-tries", kind: "int", integer: 4},
		{name: "password-pause", kind: "duration", duration: 17 * time.Minute},
	}); err != nil {
		return fmt.Errorf("BREAKER-15 defaults: %w; the proxy must offer -password-tries (default 4) and -password-pause (default 17m)", err)
	}
	return nil
}

func runPromiseBreaker15Range(ctx context.Context, cc *CaseContext) error {
	bad := []struct {
		flag string
		args []string
	}{
		{"password-tries", []string{"-password-tries=-1"}},
		{"password-tries", []string{"-password-tries=4294967296"}},
		{"password-pause", []string{"-password-pause=0"}},
		{"password-pause", []string{"-password-pause=-1s"}},
	}
	var errs []error
	for _, b := range bad {
		args := append(loginFlags(cc), b.args...)
		runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		code, out, errText, err := runBinary(runCtx, cc.Bin, nil, args...)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%v: %w", b.args, err))
			continue
		}
		if strings.Contains(errText, "flag provided but not defined: -"+b.flag) {
			errs = append(errs, fmt.Errorf("binary does not support the new flag -%s (out-of-range value %v gave exit %d)", b.flag, b.args, code))
			continue
		}
		if code != 1 {
			errs = append(errs, fmt.Errorf("%v: exit status want 1, got %d (stdout %q stderr %q)", b.args, code, out, tailLines(errText, 4)))
			continue
		}
		if !strings.Contains(errText, "Usage of ") || !strings.Contains(errText, "-password-tries") || !strings.Contains(errText, "-password-pause") {
			errs = append(errs, fmt.Errorf("%v: stderr has no usage listing the password flags; got %q", b.args, tailLines(errText, 6)))
			continue
		}
		if out != "" {
			errs = append(errs, fmt.Errorf("%v: stdout want empty, got %q", b.args, out))
		}
	}
	return errors.Join(errs...)
}

// ---------------------------------------------------------------------------
// FEAT-RULE-32 / BREAKER-10 (B4)

func runPromiseBreaker10HeldTicket(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	relay, err := k.Script(env.KDCProxyOptions{})
	if err != nil {
		return err
	}
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	up.OnRequest = func(req *Message) []byte {
		if req.Method == "CONNECT" {
			return promise407Response()
		}
		return nil
	}
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr,
		"-password-file", pw, "-cb-threshold", "1", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	m, _, err := promiseRequest(p.Addr, testGET, 10*time.Second)
	if err != nil {
		return fmt.Errorf("initial request: %w", err)
	}
	if err := breakerSuccess(m, up, 1, "initial request"); err != nil {
		return err
	}
	book := newTokenBook(k)
	initialReqs := up.Requests()
	if len(initialReqs) == 0 {
		return errors.New("initial request did not reach upstream")
	}
	if _, err := book.read(initialReqs[0].Joined("Proxy-Authorization"), "initial request"); err != nil {
		return err
	}
	// Within 1 s of the end of the login nothing is decided for a 407.
	if err := sleepCtx(ctx, attemptSettled); err != nil {
		return err
	}
	if err := promiseKillKDC(k); err != nil {
		return err
	}
	// Every request while the KDC is stopped is served from the held ticket.
	for i := 1; i <= 3; i++ {
		m, _, err := promiseRequest(p.Addr, testGET, 10*time.Second)
		if err != nil {
			return fmt.Errorf("GET %d with KDC stopped: %w", i, err)
		}
		if err := breakerSuccess(m, up, 1+i, fmt.Sprintf("GET %d with KDC stopped", i)); err != nil {
			return err
		}
	}
	// A CONNECT meeting a 407 tries a refresh; the stopped KDC fails it,
	// opening the breaker with -cb-threshold 1, and the CONNECT still gets its
	// second try from the held ticket (BREAKER-16).
	baseTGS := relay.DistinctTGSRequests()
	beforeCONNECT := len(up.Requests())
	connectsBefore := promiseMethodCount(up.Requests(), "CONNECT")
	m, _, err = promiseRequest(p.Addr, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("CONNECT while KDC stopped: %w", err)
	}
	if err := promiseCheck407Refusal(m, "CONNECT after failed refresh while breaker opens"); err != nil {
		return err
	}
	if relay.DistinctTGSRequests() <= baseTGS {
		return errors.New("CONNECT meeting a 407 did not attempt a refresh at the relay before its second try")
	}
	afterCONNECT := up.Requests()
	if got := promiseMethodCount(afterCONNECT, "CONNECT") - connectsBefore; got != 2 {
		return fmt.Errorf("CONNECT after a failed refresh reached upstream %d time(s), want 2 (first try and second try with a new token from the held ticket)", got)
	}
	if _, err := twoTransmissions(book, afterCONNECT[beforeCONNECT:], "example.com:443", "CONNECT after a failed refresh"); err != nil {
		return err
	}
	// The breaker is now open for 30 s (threshold 1). Requests with the held
	// service ticket are still served at once.
	baseRequests := len(up.Requests())
	for i := 1; i <= 3; i++ {
		t0 := time.Now()
		m, _, err := promiseRequest(p.Addr, testGET, 10*time.Second)
		if err != nil {
			return fmt.Errorf("GET %d with breaker open: %w", i, err)
		}
		if elapsed := time.Since(t0); elapsed > 3*time.Second {
			return fmt.Errorf("GET %d with breaker open took %s, want served at once from held service ticket", i, elapsed.Round(time.Millisecond))
		}
		if err := breakerSuccess(m, up, baseRequests+i, fmt.Sprintf("GET %d with breaker open", i)); err != nil {
			return err
		}
	}
	// Every one of the six GETs after the outage carries a valid token: the
	// held ticket was not dropped when the KDC stopped or the breaker opened.
	all := up.Requests()
	getIndex := 0
	for _, r := range all[1:] {
		if r.Method != "GET" {
			continue
		}
		getIndex++
		if _, err := book.read(r.Joined("Proxy-Authorization"), fmt.Sprintf("GET %d after KDC outage", getIndex)); err != nil {
			return err
		}
	}
	if getIndex != 6 {
		return fmt.Errorf("verified %d GET tokens after the outage, want 6", getIndex)
	}
	return nil
}

// ---------------------------------------------------------------------------
// FEAT-RULE-33 / BREAKER-6 (a) (B6)

func runPromiseBreaker6IdleSilence(ctx context.Context, cc *CaseContext) error {
	const lifetime = 6 * time.Second
	k, err := env.StartKDCWithOptions(ctx, env.KDCOptions{TicketLifetime: lifetime})
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr, "-password-file", pw)
	if err != nil {
		return err
	}
	defer p.Stop()
	// At start, before any request: no KDC message.
	if err := sleepCtx(ctx, 1200*time.Millisecond); err != nil {
		return err
	}
	asStart, err := k.ASReqs()
	if err != nil {
		return err
	}
	tgsStart, err := k.TGSReqs()
	if err != nil {
		return err
	}
	if asStart != 0 || tgsStart != 0 {
		return fmt.Errorf("idle proxy at start contacted the KDC (AS_REQ lines %d, TGS_REQ lines %d), want 0 before any request", asStart, tgsStart)
	}
	m, tResp, err := promiseRequest(p.Addr, testGET, 10*time.Second)
	if err != nil {
		return fmt.Errorf("first request: %w", err)
	}
	if err := breakerSuccess(m, up, 1, "first request"); err != nil {
		return err
	}
	asAfter, err := k.ASReqs()
	if err != nil {
		return err
	}
	tgsAfter, err := k.TGSReqs()
	if err != nil {
		return err
	}
	if err := sleepCtx(ctx, time.Until(tResp.Add(lifetime+time.Second))); err != nil {
		return err
	}
	asIdle, err := k.ASReqs()
	if err != nil {
		return err
	}
	tgsIdle, err := k.TGSReqs()
	if err != nil {
		return err
	}
	if asIdle != asAfter || tgsIdle != tgsAfter {
		return fmt.Errorf("idle proxy sent KDC messages after 5/6 of the %s ticket lifetime: AS_REQ %d->%d, TGS_REQ %d->%d; a clock must not start an attempt (BREAKER-6 (a))",
			lifetime, asAfter, asIdle, tgsAfter, tgsIdle)
	}
	if n := len(up.Requests()); n != 1 {
		return fmt.Errorf("idle wait added upstream requests: got %d, want 1", n)
	}
	// Saving the password file must not start a login either.
	if err := os.WriteFile(pw, []byte(k.Password+"\n"), 0o600); err != nil {
		return err
	}
	if err := sleepCtx(ctx, 2*time.Second); err != nil {
		return err
	}
	asSave, err := k.ASReqs()
	if err != nil {
		return err
	}
	tgsSave, err := k.TGSReqs()
	if err != nil {
		return err
	}
	if asSave != asAfter || tgsSave != tgsAfter {
		return fmt.Errorf("saving the password file made the idle proxy contact the KDC: AS_REQ %d->%d, TGS_REQ %d->%d; only a request may cause an attempt",
			asAfter, asSave, tgsAfter, tgsSave)
	}
	return nil
}

// ---------------------------------------------------------------------------
// FEAT-RULE-34 / BREAKER-6 (e), (f) (B7)

// promiseGrants is what the KDC has granted through a relay.
type promiseGrants struct {
	tgts, services int
	asked          int // messages for a TGT
}

// askedTGT counts the messages that ask for a TGT, by a login or by a renewal.
func askedTGT(relay *env.KDCProxy) int { return relay.DistinctASRequests() + relay.RenewRequests() }

func promiseGranted(relay *env.KDCProxy) promiseGrants {
	return promiseGrants{relay.ASGranted() + relay.RenewGranted(), relay.ServiceGranted(), askedTGT(relay)}
}

// promiseWaitReplacement waits for a new TGT, by a login or by a renewal, and
// for a new service ticket.
func promiseWaitReplacement(ctx context.Context, relay *env.KDCProxy, before promiseGrants, since time.Time, what string) error {
	tried := func() bool { return askedTGT(relay) > before.asked }
	err := newTicketGranted(ctx, relay, since, 5*time.Second, what, tried, func() bool {
		now := promiseGranted(relay)
		return now.tgts > before.tgts && now.services > before.services
	})
	if err != nil {
		now := promiseGranted(relay)
		return fmt.Errorf("%w; since the request the KDC granted %d TGT(s) and %d service ticket(s)", err, now.tgts-before.tgts, now.services-before.services)
	}
	return nil
}

// runPromiseBreaker6RefreshEarly has two proxies. The KDC answers the refresh
// of the first one, which must replace both tickets. Then the KDC falls
// silent, and the second one must forward a request with the held ticket. It
// may give up on its refresh, and a next one is allowed only after C, so the
// second proxy cannot show a replacement as well.
func runPromiseBreaker6RefreshEarly(ctx context.Context, cc *CaseContext) error {
	const lifetime = 36 * time.Second
	const serviceDelay = 24 * time.Second
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{TicketLifetime: lifetime})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	// First obtain a TGT while the service ticket is disallowed, so the service
	// ticket granted later is clearly younger than the TGT. A correct proxy may
	// stop using a ticket a sixth early; the service ticket must still be held
	// at the request after 5/6 of the TGT lifetime.
	if err := breakerKadmin(ctx, k, "modprinc -allow_tix "+k.SPN); err != nil {
		return notMeasured("disallow service ticket for the first request: %w", err)
	}
	type side struct {
		name string
		up   *RecordingUpstream
		p    *env.Proxy
	}
	answered, silent := &side{name: "KDC that answers"}, &side{name: "silent KDC"}
	for _, s := range []*side{answered, silent} {
		if s.up, err = StartRecordingUpstream(); err != nil {
			return err
		}
		defer s.up.Close()
		if s.p, err = promiseStartProxy(ctx, cc, k, s.up.Addr, "-password-file", pw); err != nil {
			return err
		}
		defer s.p.Stop()
	}
	// Both TGTs are asked for within a moment, so one clock serves for both.
	first := time.Now()
	var last time.Time
	for _, s := range []*side{answered, silent} {
		before := promiseGranted(relay)
		var m *Message
		if m, last, err = promiseRequest(s.p.Addr, testGET, 10*time.Second); err != nil {
			return fmt.Errorf("TGT-only first request: %w", err)
		}
		if err := breakerRefusal(m, s.up, 0, "TGT-only first request"); err != nil {
			return err
		}
		if promiseGranted(relay).tgts == before.tgts {
			return notMeasured("the first request did not get a TGT")
		}
	}
	if d := last.Sub(first); d > time.Second {
		return notMeasured("the two first requests took %s, want both TGTs at the same time", d.Round(time.Millisecond))
	}
	// 2 s before the end of the older TGT, everything after 5/6 must be over.
	inTime := provablyEarly(first.Add(lifetime - 2*time.Second))
	if err := breakerKadmin(ctx, k, "modprinc +allow_tix "+k.SPN); err != nil {
		return notMeasured("allow service ticket: %w", err)
	}
	if err := sleepCtx(ctx, time.Until(last.Add(serviceDelay))); err != nil {
		return err
	}
	for _, s := range []*side{answered, silent} {
		before := promiseGranted(relay)
		m, _, err := promiseRequest(s.p.Addr, testGET, 10*time.Second)
		if err != nil {
			return fmt.Errorf("service-ticket request: %w", err)
		}
		if err := breakerSuccess(m, s.up, 1, "service-ticket request"); err != nil {
			return err
		}
		if promiseGranted(relay).services == before.services {
			return notMeasured("the service-ticket request did not get a service ticket")
		}
	}
	if err := sleepCtx(ctx, time.Until(last.Add(lifetime*5/6+time.Second))); err != nil {
		return err
	}
	forward := func(s *side) error {
		label := "request past 5/6, " + s.name
		// At once, with the tolerance. A longer wait would run into the end of
		// the ticket.
		m, _, err := promiseRequest(s.p.Addr, testGET, 2*time.Second)
		if err != nil {
			return fmt.Errorf("%s: not forwarded beside the refresh: %w", label, err)
		}
		if err := breakerSuccess(m, s.up, 2, label); err != nil {
			return err
		}
		book := newTokenBook(k)
		for i, r := range s.up.Requests() {
			if _, err := book.read(r.Joined("Proxy-Authorization"), fmt.Sprintf("%s: request %d", s.name, i+1)); err != nil {
				return err
			}
		}
		return nil
	}
	before, since := promiseGranted(relay), time.Now()
	if err := forward(answered); err != nil {
		return inTime(err)
	}
	if err := inTime(errors.New("the request past 5/6")); isNotMeasured(err) {
		return err
	}
	if err := promiseWaitReplacement(ctx, relay, before, since, "new TGT and new service ticket after the request past 5/6"); err != nil {
		return err
	}
	resume, err := promiseFreezeKDC(k)
	if err != nil {
		return err
	}
	defer resume()
	if err := forward(silent); err != nil {
		return inTime(err)
	}
	return nil
}

func runPromiseBreaker6DeclinedRenewal(ctx context.Context, cc *CaseContext) error {
	const lifetime = 36 * time.Second
	k, err := env.StartKDCWithOptions(ctx, env.KDCOptions{TicketLifetime: lifetime})
	if err != nil {
		return err
	}
	defer k.Stop()
	relay, err := k.Script(env.KDCProxyOptions{DeclineRenewal: true})
	if err != nil {
		return err
	}
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr, "-password-file", pw)
	if err != nil {
		return err
	}
	defer p.Stop()
	m, tResp, err := promiseRequest(p.Addr, testGET, 10*time.Second)
	if err != nil {
		return fmt.Errorf("first request: %w", err)
	}
	if err := breakerSuccess(m, up, 1, "first request"); err != nil {
		return err
	}
	before := promiseGranted(relay)
	baseRenewReq := relay.RenewRequests()
	if err := sleepCtx(ctx, time.Until(tResp.Add(lifetime*5/6+time.Second))); err != nil {
		return err
	}
	since := time.Now()
	m, _, err = promiseRequest(p.Addr, testGET, 10*time.Second)
	if err != nil {
		return fmt.Errorf("request past 5/6 with declined renewal: %w", err)
	}
	if err := breakerSuccess(m, up, 2, "request past 5/6 with declined renewal"); err != nil {
		return err
	}
	// No new request is sent: a login that follows a declined renewal must be
	// part of the same attempt, and a granted TGT then asks for the service
	// ticket.
	if err := promiseWaitReplacement(ctx, relay, before, since, "new TGT and new service ticket in the attempt whose renewal is declined"); err != nil {
		return fmt.Errorf("%w; the KDC declined %d renewal(s) with error 12", err, relay.RenewRequests()-baseRenewReq)
	}
	return nil
}

func runPromiseBreaker6ExpiredServiceTicket(ctx context.Context, cc *CaseContext) error {
	const lifetime = 36 * time.Second
	k, err := env.StartKDCWithOptions(ctx, env.KDCOptions{TicketLifetime: lifetime})
	if err != nil {
		return err
	}
	defer k.Stop()
	relay, err := k.Script(env.KDCProxyOptions{})
	if err != nil {
		return err
	}
	defer relay.Close()
	if err := breakerKadmin(ctx, k, "modprinc -maxlife 6s "+k.SPN); err != nil {
		return fmt.Errorf("shorten service-ticket lifetime: %w", err)
	}
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr, "-password-file", pw)
	if err != nil {
		return err
	}
	defer p.Stop()
	m, tResp, err := promiseRequest(p.Addr, testGET, 10*time.Second)
	if err != nil {
		return fmt.Errorf("first request: %w", err)
	}
	if err := breakerSuccess(m, up, 1, "first request"); err != nil {
		return err
	}
	before := promiseGranted(relay)
	if err := sleepCtx(ctx, time.Until(tResp.Add(lifetime*5/6+time.Second))); err != nil {
		return err
	}
	// The service ticket (6 s) ended long ago; the TGT is past 5/6 but still
	// usable. The ordinary attempt must renew or log in to replace the TGT.
	since := time.Now()
	m, _, err = promiseRequest(p.Addr, testGET, 10*time.Second)
	if err != nil {
		return fmt.Errorf("request after service ticket ended: %w", err)
	}
	if err := breakerSuccess(m, up, 2, "request after service ticket ended"); err != nil {
		return err
	}
	reqs := up.Requests()
	if len(reqs) < 2 {
		return fmt.Errorf("upstream saw %d requests, want 2", len(reqs))
	}
	if _, err := verifyNegotiateHeader(k, reqs[1].Joined("Proxy-Authorization"), "request after service ticket ended"); err != nil {
		return fmt.Errorf("%w: the request was not forwarded with a usable new service ticket", err)
	}
	return promiseWaitReplacement(ctx, relay, before, since, "new TGT and new service ticket in the ordinary attempt after the service ticket ended")
}

// ---------------------------------------------------------------------------
// FEAT-RULE-35 / BREAKER-8 (B8)

func runPromiseBreaker8MissingFile(ctx context.Context, cc *CaseContext) error {
	const threshold = 2
	const cooldown = 10 * time.Second
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr,
		"-password-file", pw,
		"-cb-threshold", fmt.Sprint(threshold),
		"-cb-timeout", cooldown.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	if err := os.Remove(pw); err != nil {
		return err
	}
	if err := sleepCtx(ctx, fileSettled); err != nil {
		return err
	}
	for i := 0; i < threshold+3; i++ {
		m, _, err := promiseRequest(p.Addr, testGET, 8*time.Second)
		if err != nil {
			return fmt.Errorf("missing-file request %d: %w", i+1, err)
		}
		if err := breakerRefusal(m, up, 0, fmt.Sprintf("missing-file request %d", i+1)); err != nil {
			return err
		}
	}
	// A login is barred while the value is missing, so each attempt is a void
	// and sends nothing, not even an AS request without a proof.
	if err := silentKDC(ctx, relay, kdcCount{}, "requests while the password file is missing"); err != nil {
		return err
	}
	if err := promiseWritePassword(pw, k.Password+"\n"); err != nil {
		return err
	}
	t0 := time.Now()
	m, _, err := promiseRequest(p.Addr, testGET, 8*time.Second)
	if err != nil {
		return fmt.Errorf("after restoring the password file: %w", err)
	}
	elapsed := time.Since(t0)
	if err := breakerSuccess(m, up, 1, "after restoring the password file"); err != nil {
		return fmt.Errorf("%w: %d requests with a missing file must not open the breaker; next request after restoring the file must work at once, not wait for C=%s",
			err, threshold+3, cooldown)
	}
	if elapsed > 3*time.Second {
		return fmt.Errorf("after restoring the password file the request took %s, want immediately without waiting for C=%s (missing-file requests are voids and must not open the breaker)",
			elapsed.Round(time.Millisecond), cooldown)
	}
	return nil
}

// ---------------------------------------------------------------------------
// FEAT-RULE-36 / BREAKER-16 (T7)

func runPromiseBreaker16RefreshLimit(ctx context.Context, cc *CaseContext) error {
	const cooldown = 8 * time.Second
	const burst = 5
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	relay, err := k.Script(env.KDCProxyOptions{})
	if err != nil {
		return err
	}
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	var challenge atomic.Bool
	up.OnRequest = func(req *Message) []byte {
		if req.Method == "CONNECT" && challenge.Load() {
			return promise407Response()
		}
		return nil
	}
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	// Threshold high so the breaker stays closed; cooldown is the 407 limit.
	p, err := promiseStartProxy(ctx, cc, k, up.Addr,
		"-password-file", pw, "-cb-threshold", "1000", "-cb-timeout", cooldown.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	m, _, err := promiseRequest(p.Addr, testGET, 10*time.Second)
	if err != nil {
		return fmt.Errorf("initial GET: %w", err)
	}
	if err := breakerSuccess(m, up, 1, "initial GET"); err != nil {
		return err
	}
	baseDistinctAS := relay.DistinctASRequests()
	baseASGranted := relay.ASGranted()
	baseTGS := relay.DistinctTGSRequests()
	baseService := relay.ServiceGranted()
	// Within 1 s of the end of the login nothing is decided for a 407.
	if err := sleepCtx(ctx, attemptSettled); err != nil {
		return err
	}
	challenge.Store(true)
	book := newTokenBook(k)
	first, err := book.read(up.Requests()[0].Joined("Proxy-Authorization"), "initial GET")
	if err != nil {
		return err
	}
	held := first.Ticket
	// sendChallenge sends a CONNECT that meets two 407s. If the first one causes
	// a refresh, the CONNECT is in it, and its second token must be made from
	// the new ticket. Every other token must be made from the held ticket.
	sendChallenge := func(label string, refresh bool) (time.Time, error) {
		start := time.Now()
		before := len(up.Requests())
		m, done, err := promiseRequest(p.Addr, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", 10*time.Second)
		if err != nil {
			return done, fmt.Errorf("%s: %w", label, err)
		}
		if err := promiseCheck407Refusal(m, label); err != nil {
			return done, err
		}
		reqs := up.Requests()
		tokens, err := twoTransmissions(book, reqs[before:], "example.com:443", label)
		if err != nil {
			return done, err
		}
		if tokens[0].Ticket != held {
			return done, fmt.Errorf("%s: the first token was not made from the ticket that the KDC granted last", label)
		}
		switch renewed := tokens[1].Ticket != held; {
		case refresh && !renewed:
			err := fmt.Errorf("%s: the second token was made from the old ticket, want the one that the refresh got", label)
			if slow := relay.SlowestAnswer(start); slow > quickKDC {
				return done, notMeasured("%w; the KDC took %s, and the proxy may give up on a slow one", err, slow.Round(time.Millisecond))
			}
			return done, err
		case !refresh && renewed:
			return done, fmt.Errorf("%s: the second token was made from another ticket, want the held one", label)
		}
		held = tokens[1].Ticket
		return done, nil
	}
	checkNoLogin := func(label string) error {
		if relay.DistinctASRequests() != baseDistinctAS || relay.ASGranted() != baseASGranted {
			return fmt.Errorf("%s caused a login while the TGT was good: distinct AS %d->%d, AS granted %d->%d",
				label, baseDistinctAS, relay.DistinctASRequests(), baseASGranted, relay.ASGranted())
		}
		return nil
	}
	waitRefresh := func(label string, prevTGS, prevService int) error {
		tried := func() bool { return relay.DistinctTGSRequests() > prevTGS }
		if err := newTicketGranted(ctx, relay, time.Now(), 3*time.Second, label, tried, func() bool {
			return relay.DistinctTGSRequests() > prevTGS && relay.ServiceGranted() > prevService
		}); err != nil {
			return fmt.Errorf("%w; a proxy that does not refresh after a 407 is caught here (distinct TGS %d->%d, service granted %d->%d)",
				err, prevTGS, relay.DistinctTGSRequests(), prevService, relay.ServiceGranted())
		}
		if err := sleepCtx(ctx, 150*time.Millisecond); err != nil {
			return err
		}
		if d := relay.DistinctTGSRequests() - prevTGS; d != 1 {
			return fmt.Errorf("%s caused %d distinct TGS refresh request(s), want exactly 1", label, d)
		}
		if d := relay.ServiceGranted() - prevService; d != 1 {
			return fmt.Errorf("%s caused %d granted service ticket refresh(es), want exactly 1", label, d)
		}
		return nil
	}
	// The first challenged CONNECT alone opens the first cooldown window.
	tFirst := time.Now()
	tFirstDone, err := sendChallenge("first challenged CONNECT", true)
	if err != nil {
		return err
	}
	if err := waitRefresh("first challenged CONNECT", baseTGS, baseService); err != nil {
		return err
	}
	if err := checkNoLogin("first challenged CONNECT"); err != nil {
		return err
	}
	baseTGS1 := relay.DistinctTGSRequests()
	baseService1 := relay.ServiceGranted()
	// Further challenged CONNECTs follow, the last of them shortly before the
	// last moment that is provably too early for a refresh. The first refresh
	// cannot have ended before its CONNECT was sent.
	tooEarly := provablyEarly(tFirst.Add(cooldown - time.Second))
	for i := 1; i <= burst; i++ {
		label := fmt.Sprintf("challenged CONNECT %d inside the cooldown", i)
		if i == burst {
			label = "challenged CONNECT near the end of the cooldown"
			if err := sleepCtx(ctx, time.Until(tFirst.Add(cooldown-time.Second-probeRoom))); err != nil {
				return err
			}
		}
		if _, err := sendChallenge(label, false); err != nil {
			return tooEarly(err)
		}
		if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
			return err
		}
		if relay.DistinctTGSRequests() != baseTGS1 || relay.ServiceGranted() != baseService1 {
			return tooEarly(fmt.Errorf("%s: another refresh inside -cb-timeout=%s (distinct TGS %d->%d, service granted %d->%d), want none",
				label, cooldown, baseTGS1, relay.DistinctTGSRequests(), baseService1, relay.ServiceGranted()))
		}
	}
	if err := checkNoLogin("challenged CONNECTs inside cooldown"); err != nil {
		return err
	}
	// After the cooldown, one challenge must cause exactly one new refresh and
	// still no login.
	if wait := time.Until(tFirstDone.Add(cooldown + time.Second)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	baseTGS2 := relay.DistinctTGSRequests()
	baseService2 := relay.ServiceGranted()
	if _, err := sendChallenge("challenged CONNECT after cooldown", true); err != nil {
		return err
	}
	if err := waitRefresh("challenged CONNECT after cooldown", baseTGS2, baseService2); err != nil {
		return err
	}
	if err := checkNoLogin("challenged CONNECT after cooldown"); err != nil {
		return err
	}
	return nil
}

func runPromiseBreaker16ConnectRetry(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	relay, err := k.Script(env.KDCProxyOptions{})
	if err != nil {
		return err
	}
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	up.OnRequest = func(req *Message) []byte {
		if req.Method == "CONNECT" {
			return promise407Response()
		}
		return nil
	}
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr,
		"-password-file", pw, "-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	m, _, err := promiseRequest(p.Addr, testGET, 10*time.Second)
	if err != nil {
		return fmt.Errorf("initial GET: %w", err)
	}
	if err := breakerSuccess(m, up, 1, "initial GET"); err != nil {
		return err
	}
	reqs := up.Requests()
	if len(reqs) == 0 {
		return errors.New("initial GET did not reach upstream")
	}
	book := newTokenBook(k)
	if _, err := book.read(reqs[0].Joined("Proxy-Authorization"), "initial GET"); err != nil {
		return err
	}
	// Within 1 s of the end of the login nothing is decided for a 407.
	if err := sleepCtx(ctx, attemptSettled); err != nil {
		return err
	}
	if err := promiseKillKDC(k); err != nil {
		return err
	}
	baseTGS := relay.DistinctTGSRequests()
	baseReqs := len(up.Requests())
	m, _, err = promiseRequest(p.Addr, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("CONNECT after KDC stopped: %w", err)
	}
	if err := promiseCheck407Refusal(m, "CONNECT after failed refresh"); err != nil {
		return err
	}
	if relay.DistinctTGSRequests() <= baseTGS {
		return errors.New("CONNECT meeting a 407 did not attempt a refresh at the relay before its second try")
	}
	after := up.Requests()
	_, err = twoTransmissions(book, after[baseReqs:], "example.com:443", "CONNECT whose refresh failed")
	return err
}

// runPromiseBreaker8Unreached closes the port of the KDC, so that a login finds
// nobody there. That is a failure that counts (BREAKER-8), and with a threshold
// of 1 it opens the breaker. Then a KDC is there again, on the same port.
func runPromiseBreaker8Unreached(ctx context.Context, cc *CaseContext) error {
	return together(map[string]func() error{
		"threshold 1": func() error { return breakerUnreached(ctx, cc, "1") },
		"threshold 2": func() error { return breakerUnreached(ctx, cc, "2") },
	})
}

func breakerUnreached(ctx context.Context, cc *CaseContext, threshold string) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer func() { relay.Close() }()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	// The attempt may last L = 30 s, and the breaker is open from its end.
	p, err := promiseStartProxy(ctx, cc, k, up.Addr, "-cb-threshold", threshold, "-cb-timeout", "60s")
	if err != nil {
		return err
	}
	defer p.Stop()
	port := relay.Port()
	relay.Close()
	release, err := env.HoldPort(port)
	if err != nil {
		return notMeasured("the port of the KDC could not be kept closed: %w", err)
	}
	defer release()
	m, _, err := promiseRequest(p.Addr, testGET, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("no KDC at the port: %w", err)
	}
	if err := breakerRefusal(m, up, 0, "no KDC at the port"); err != nil {
		return err
	}
	release()
	again, err := k.ScriptOn(port, env.KDCProxyOptions{})
	if err != nil {
		return notMeasured("the KDC could not come back to its port: %w", err)
	}
	relay = again
	// Stay clear of the second around the end of the attempt (BREAKER-1).
	if err := sleepCtx(ctx, ptTol+100*time.Millisecond); err != nil {
		return err
	}
	// BREAKER-1 times when an error is ready. Reading its body also
	// measures delivery, which the breaker does not bound.
	m, _, err = promiseRequest(p.Addr, testGET, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("next request, KDC there again: %w", err)
	}
	if threshold == "2" {
		// One failure must not yet open this breaker. An ordinary refusal
		// alone cannot prove it opened. The KDC may still be unreachable
		// to the library even though the lab has restored its port.
		if m.StatusCode != 200 {
			if err := breakerRefusal(m, up, 0, "next request"); err != nil {
				return err
			}
			if string(m.Body) == breakerErrBody {
				return wireFailure("the breaker opened after only one failed attempt")
			}
			return notMeasured("no successful login after restoring the KDC, with no sign that the breaker opened")
		}
		return breakerSuccess(m, up, 1, "next request")
	}
	// BREAKER-12 permits opening the connection before obtaining a token.
	// Neither request may have reached the upstream.
	if err := breakerRefusal(m, up, 0, "next request, KDC there again"); err != nil {
		return err
	}
	return silentKDC(ctx, relay, kdcCount{}, "a KDC that nobody reached must open the breaker too")
}

func runPromiseBreaker16POST407(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	relay, err := k.Script(env.KDCProxyOptions{})
	if err != nil {
		return err
	}
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	var challenged atomic.Bool
	up.OnRequest = func(req *Message) []byte {
		if req.Method == "POST" && challenged.Load() {
			return promise407Response()
		}
		return nil
	}
	pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
	if err != nil {
		return err
	}
	p, err := promiseStartProxy(ctx, cc, k, up.Addr,
		"-password-file", pw, "-cb-threshold", "1000", "-cb-timeout", "3s")
	if err != nil {
		return err
	}
	defer p.Stop()
	m, _, err := promiseRequest(p.Addr, testGET, 10*time.Second)
	if err != nil {
		return fmt.Errorf("initial GET: %w", err)
	}
	if err := breakerSuccess(m, up, 1, "initial GET"); err != nil {
		return err
	}
	book := newTokenBook(k)
	first, err := book.read(up.Requests()[0].Joined("Proxy-Authorization"), "initial GET")
	if err != nil {
		return err
	}
	baseDistinctAS := relay.DistinctASRequests()
	baseASGranted := relay.ASGranted()
	baseTGS := relay.DistinctTGSRequests()
	baseService := relay.ServiceGranted()
	baseReqs := len(up.Requests())
	// Within 1 s of the end of the login nothing is decided for a 407.
	if err := sleepCtx(ctx, attemptSettled); err != nil {
		return err
	}
	challenged.Store(true)
	tPost := time.Now()
	const body = "post-body-407"
	postReq := fmt.Sprintf("POST http://example.com/post HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	m, _, err = promiseRequest(p.Addr, postReq, 10*time.Second)
	if err != nil {
		return fmt.Errorf("POST meeting 407: %w", err)
	}
	if err := promiseCheck407Refusal(m, "POST meeting 407"); err != nil {
		return err
	}
	afterReqs := up.Requests()
	posts := 0
	for _, r := range afterReqs[baseReqs:] {
		if r.Method == "POST" {
			posts++
			if string(r.Body) != body {
				return fmt.Errorf("POST body at upstream %q, want %q", string(r.Body), body)
			}
		}
	}
	if posts != 1 {
		return fmt.Errorf("POST meeting a 407 reached upstream %d time(s), want exactly 1 (non-CONNECT requests are never retried)", posts)
	}
	tried := func() bool { return relay.DistinctTGSRequests() > baseTGS }
	if err := newTicketGranted(ctx, relay, tPost, 3*time.Second, "refresh at relay after POST 407", tried, func() bool {
		return relay.DistinctTGSRequests() > baseTGS && relay.ServiceGranted() > baseService
	}); err != nil {
		return fmt.Errorf("%w; a proxy that does not refresh after a POST 407 is caught here (distinct TGS %d->%d, service granted %d->%d)",
			err, baseTGS, relay.DistinctTGSRequests(), baseService, relay.ServiceGranted())
	}
	if err := sleepCtx(ctx, 150*time.Millisecond); err != nil {
		return err
	}
	if d := relay.DistinctTGSRequests() - baseTGS; d != 1 {
		return fmt.Errorf("POST meeting a 407 caused %d distinct TGS refresh request(s), want exactly 1 in -cb-timeout", d)
	}
	if d := relay.ServiceGranted() - baseService; d != 1 {
		return fmt.Errorf("POST meeting a 407 caused %d granted service ticket refresh(es), want exactly 1", d)
	}
	if relay.DistinctASRequests() != baseDistinctAS || relay.ASGranted() != baseASGranted {
		return fmt.Errorf("POST meeting a 407 caused a login while the TGT was good (distinct AS %d->%d, AS granted %d->%d)",
			baseDistinctAS, relay.DistinctASRequests(), baseASGranted, relay.ASGranted())
	}
	// The new ticket replaces the old one. 1 s after the end of the refresh that
	// is certain.
	if err := sleepCtx(ctx, time.Second); err != nil {
		return err
	}
	if m, _, err = promiseRequest(p.Addr, testGET, 10*time.Second); err != nil {
		return fmt.Errorf("GET after the refresh: %w", err)
	}
	if err := breakerSuccess(m, up, baseReqs+2, "GET after the refresh"); err != nil {
		return err
	}
	last, err := book.read(up.Requests()[baseReqs+1].Joined("Proxy-Authorization"), "GET after the refresh")
	if err != nil {
		return err
	}
	if last.Ticket == first.Ticket {
		return errors.New("GET after the refresh: the token was made from the old ticket, want the one that the refresh got")
	}
	return nil
}
func init() {
	registerCoded(CodedCase{
		ID: "rule-breaker-2-burst-rejected", Catalogue: "FEAT-RULE-30", Parallel: true,
		Catches: "starts one login per joined request, spreads refusals of one failed attempt over more than 1 s, or contacts upstream after a failed burst",
		Run:     runPromiseBreaker2BurstRejected,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-2-silent-deadline", Catalogue: "FEAT-RULE-30", Parallel: true,
		Catches: "leaves a silent-KDC request or a late joiner unanswered past L=30s, or sends a TGS request for it",
		Run:     runPromiseBreaker2SilentDeadline,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-3-abandoned-login", Catalogue: "FEAT-RULE-30", Parallel: true,
		Catches: "ends a login when its client leaves, or makes a second proof when the answer to the first one is lost",
		Run:     runPromiseBreaker3AbandonedLogin,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-8-unreached", Catalogue: "FEAT-RULE-12", Parallel: true,
		Catches: "does not count an attempt that found no KDC at the port, so that the breaker stays closed",
		Run:     runPromiseBreaker8Unreached,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-15-alternating-pause", Catalogue: "FEAT-RULE-31", Parallel: true,
		Catches: "sends more proofs than -password-tries with alternating wrong values, keeps sending proofs during -password-pause, or keeps refusing after it; wrong 502/Proxy-Status/Retry-After",
		Run:     runPromiseBreaker15Alternating,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-15-lost-answers", Catalogue: "FEAT-RULE-31", Parallel: true,
		Catches: "does not count a proof whose KDC answer was lost, or lets a new proof through during the pause",
		Run:     runPromiseBreaker15LostAnswers,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-15-accepted-refund", Catalogue: "FEAT-RULE-31", Parallel: true,
		Catches: "does not take one off the proof count when the KDC accepts a proof, so the limit triggers one proof too early",
		Run:     runPromiseBreaker15AcceptedRefund,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-15-tries-off", Catalogue: "FEAT-RULE-31", Parallel: true,
		Catches: "treats -password-tries 0 as the default limit or otherwise blocks proofs after repeated wrong logins",
		Run:     runPromiseBreaker15TriesOff,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-15-flag-defaults", Catalogue: "FEAT-RULE-31", Parallel: true,
		Catches: "does not offer -password-tries default 4 and -password-pause default 17m in usage",
		Run:     runPromiseBreaker15Defaults,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-15-flag-range", Catalogue: "FEAT-RULE-31", Parallel: true,
		Catches: "accepts out-of-range -password-tries or -password-pause, or exits with a status other than 1 and no usage",
		Run:     runPromiseBreaker15Range,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-10-held-ticket", Catalogue: "FEAT-RULE-32", Parallel: true,
		Catches: "drops the held service ticket when the KDC stops or the breaker opens, refuses requests while the breaker is open, or fails CONNECT's second try with the held ticket",
		Run:     runPromiseBreaker10HeldTicket,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-6-idle-silence", Catalogue: "FEAT-RULE-33", Parallel: true,
		Catches: "contacts the KDC at start, after 5/6 of an idle short ticket lifetime, or when the password file is saved",
		Run:     runPromiseBreaker6IdleSilence,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-6-refresh-early", Catalogue: "FEAT-RULE-34", Parallel: true,
		Catches: "blocks the first request past 5/6 of the TGT lifetime on the slow KDC, or does not replace the TGT afterwards",
		Run:     runPromiseBreaker6RefreshEarly,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-6-declined-renewal", Catalogue: "FEAT-RULE-34", Parallel: true,
		Catches: "gives up when the KDC declines the TGT renewal instead of logging in during the same attempt",
		Run:     runPromiseBreaker6DeclinedRenewal,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-6-expired-service-ticket", Catalogue: "FEAT-RULE-34", Parallel: true,
		Catches: "uses the old TGT for the service ticket when the service ticket ended past 5/6, instead of replacing the TGT in the ordinary attempt",
		Run:     runPromiseBreaker6ExpiredServiceTicket,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-8-missing-file", Catalogue: "FEAT-RULE-35", Parallel: true,
		Catches: "counts requests with a missing password file toward the breaker, so restoring the file is refused or delayed by -cb-timeout",
		Run:     runPromiseBreaker8MissingFile,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-16-refresh-limit", Catalogue: "FEAT-RULE-36", Parallel: true,
		Catches: "starts a refresh for each 407 (more than one per -cb-timeout), logs in while the TGT is good, or does not give a challenged CONNECT its second try",
		Run:     runPromiseBreaker16RefreshLimit,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-16-connect-retry", Catalogue: "FEAT-RULE-36", Parallel: true,
		Catches: "refuses a CONNECT after a failed refresh, or reuses the first token instead of a new authenticator from the held ticket",
		Run:     runPromiseBreaker16ConnectRetry,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-16-post-407", Catalogue: "FEAT-RULE-36", Parallel: true,
		Catches: "retries a POST after 407, reaches upstream more than once, or answers without 502 error=proxy_internal_error received-status=407",
		Run:     runPromiseBreaker16POST407,
	})
}
