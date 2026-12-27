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

func promiseStartProxy(ctx context.Context, cc *CaseContext, k *env.KDC, upstream string, flags ...string) (*env.Proxy, error) {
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

func promiseProofASLines(k *env.KDC) (int, error) {
	data, err := os.ReadFile(k.Dir + "/kdc.log")
	if err != nil {
		return 0, err
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "AS_REQ") && !strings.Contains(line, "NEEDED_PREAUTH") {
			n++
		}
	}
	return n, nil
}

func promiseProofCount(ctx context.Context, k *env.KDC, label string) (int, error) {
	if err := sleepCtx(ctx, 60*time.Millisecond); err != nil {
		return 0, err
	}
	n, err := promiseProofASLines(k)
	if err != nil {
		return 0, fmt.Errorf("%s: read KDC log: %w", label, err)
	}
	return n, nil
}

func promiseCheckUsedUpRefusal(m *Message, label string) error {
	if m == nil {
		return fmt.Errorf("%s: no response", label)
	}
	if m.StatusCode != 502 {
		return fmt.Errorf("%s: status want 502 for used-up proofs, got %d %q", label, m.StatusCode, string(m.Body))
	}
	ok := false
	for _, e := range proxyStatusErrors(m.Fields) {
		if e == "proxy_internal_error" {
			ok = true
			break
		}
	}
	if !ok {
		return fmt.Errorf("%s: Proxy-Status errors %v, want proxy_internal_error (header %q)", label, proxyStatusErrors(m.Fields), m.Joined("Proxy-Status"))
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
	for _, joined := range m.Values("Proxy-Status") {
		for _, member := range strings.Split(joined, ",") {
			parts := strings.Split(member, ";")
			if len(parts) < 3 || !strings.EqualFold(strings.TrimSpace(parts[0]), "spnego-proxy") {
				continue
			}
			errVal, recvVal := "", ""
			for _, p := range parts[1:] {
				key, value, ok := strings.Cut(strings.TrimSpace(p), "=")
				if !ok {
					continue
				}
				value = strings.Trim(strings.TrimSpace(value), `"`)
				switch strings.ToLower(strings.TrimSpace(key)) {
				case "error":
					errVal = value
				case "received-status":
					recvVal = value
				}
			}
			if errVal == "proxy_internal_error" && recvVal == "407" {
				return nil
			}
		}
	}
	return fmt.Errorf("%s: Proxy-Status %q, want spnego-proxy error=proxy_internal_error and received-status=407", label, m.Joined("Proxy-Status"))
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

func promiseWaitFor(ctx context.Context, timeout time.Duration, what string, fn func() (bool, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		ok, err := fn()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout after %s waiting for %s", timeout, what)
		}
		if err := sleepCtx(ctx, 20*time.Millisecond); err != nil {
			return err
		}
	}
}

// ---------------------------------------------------------------------------
// FEAT-RULE-30 / BREAKER-2 (B1)

func runPromiseBreaker2BurstRejected(ctx context.Context, cc *CaseContext) error {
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
	baseAS, err := k.ASReqs()
	if err != nil {
		return err
	}
	baseTGS, err := k.TGSReqs()
	if err != nil {
		return err
	}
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
	asAfter, err := k.ASReqs()
	if err != nil {
		return err
	}
	tgsAfter, err := k.TGSReqs()
	if err != nil {
		return err
	}
	if d := asAfter - baseAS; d < 1 || d > 2 {
		return fmt.Errorf("ten parallel requests caused %d AS_REQ line(s), want one attempt (1 or 2 AS lines for the single proof); KDC tail: %s", d, k.LogTail(8))
	}
	if tgsAfter != baseTGS {
		return fmt.Errorf("ten parallel requests changed TGS_REQ count %d->%d, want no service-ticket request after a failed login", baseTGS, tgsAfter)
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

// ---------------------------------------------------------------------------
// FEAT-RULE-31 / BREAKER-15 (B2)

func promiseWritePassword(pw, value string) error {
	return os.WriteFile(pw, []byte(value), 0o600)
}

func runPromiseBreaker15Alternating(ctx context.Context, cc *CaseContext) error {
	const tries = 2
	const pause = 6 * time.Second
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
	baseProof, err := promiseProofCount(ctx, k, "baseline")
	if err != nil {
		return err
	}
	wrongs := []string{"wrong-alt-a\n", "wrong-alt-b\n"}
	var lastRaiseStart, lastRaiseEnd time.Time
	prevProofs := baseProof
	usedUpSeen := false
	for i := 0; i < tries+4; i++ {
		if err := promiseWritePassword(pw, wrongs[i%2]); err != nil {
			return err
		}
		tStart := time.Now()
		m, tEnd, err := promiseRequest(p.Addr, testGET, 8*time.Second)
		if err != nil {
			return fmt.Errorf("alternating request %d: %w", i+1, err)
		}
		if m.StatusCode >= 200 && m.StatusCode < 300 {
			return fmt.Errorf("alternating request %d with a wrong password was forwarded (status %d)", i+1, m.StatusCode)
		}
		if err := promiseCheckUsedUpRefusal(m, fmt.Sprintf("alternating request %d", i+1)); err != nil {
			return err
		}
		if got := len(up.Requests()); got != 0 {
			return fmt.Errorf("wrong-password request %d reached upstream (%d request(s))", i+1, got)
		}
		proofs, err := promiseProofCount(ctx, k, fmt.Sprintf("alternating request %d", i+1))
		if err != nil {
			return err
		}
		delta := proofs - baseProof
		if delta > tries {
			return fmt.Errorf("alternating requests sent %d proof(s) to the KDC, want at most -password-tries=%d before the pause; KDC tail: %s",
				delta, tries, k.LogTail(8))
		}
		if proofs > prevProofs {
			// Track the latest request whose proof raised the count.
			lastRaiseStart, lastRaiseEnd = tStart, tEnd
			prevProofs = proofs
		}
		if delta == tries {
			usedUpSeen = true
			break
		}
	}
	if !usedUpSeen {
		return fmt.Errorf("after %d alternating wrong-password requests the counted proof limit -password-tries=%d was not reached (proof lines %d)",
			tries+4, tries, func() int { n, _ := promiseProofASLines(k); return n - baseProof }())
	}
	if lastRaiseStart.IsZero() {
		return errors.New("no attempt recorded as raising the proof count")
	}
	// Immediately after the counted sendings, no proof may reach the KDC
	// whatever the file holds: wrong values and the right one alike.
	checks := []string{"wrong-alt-c\n", k.Password + "\n", "wrong-alt-d\n", "wrong-alt-a\n"}
	earlyDeadline := lastRaiseStart.Add(pause - time.Second)
	// The attempt end is at most 1 s before its refusal arrived (BREAKER-2);
	// keep these checks well inside the pause of the earliest possible end.
	for i, value := range checks {
		if err := promiseWritePassword(pw, value); err != nil {
			return err
		}
		t0 := time.Now()
		m, _, err := promiseRequest(p.Addr, testGET, 5*time.Second)
		if err != nil {
			return fmt.Errorf("pause request %d: %w", i+1, err)
		}
		if err := promiseCheckUsedUpRefusal(m, fmt.Sprintf("pause request %d", i+1)); err != nil {
			return err
		}
		if len(up.Requests()) != 0 {
			return fmt.Errorf("pause request %d reached upstream", i+1)
		}
		proofs, err := promiseProofCount(ctx, k, fmt.Sprintf("pause request %d", i+1))
		if err != nil {
			return err
		}
		if proofs != baseProof+tries {
			return fmt.Errorf("pause request %d (file %q): proof lines at KDC changed to %d, want no proof after the %d counted sendings until %s has passed since the attempt end; KDC tail: %s",
				i+1, strings.TrimSpace(value), proofs, tries, pause, k.LogTail(8))
		}
		if t0.After(earlyDeadline) {
			// Keep the test honest: the check should have run inside the
			// pause measured from the earliest possible end.
			return fmt.Errorf("test timing: pause request %d started too late (%s after last raising request, want before %s)",
				i+1, t0.Sub(lastRaiseStart).Round(time.Millisecond), pause-time.Second)
		}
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
	m, _, err := promiseRequest(p.Addr, testGET, 8*time.Second)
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
	proofs, err := promiseProofCount(ctx, k, "after pause right password")
	if err != nil {
		return err
	}
	if proofs <= baseProof+tries {
		return fmt.Errorf("after pause right password did not send an accepted proof to the KDC (proof lines stayed %d)", proofs)
	}
	return nil
}

func runPromiseBreaker15LostAnswers(ctx context.Context, cc *CaseContext) error {
	const tries = 1
	const pause = 6 * time.Second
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
	baseProof, err := promiseProofCount(ctx, k, "lost baseline")
	if err != nil {
		return err
	}
	tStart := time.Now()
	m, tEnd, err := promiseRequest(p.Addr, testGET, 35*time.Second)
	if err != nil {
		return fmt.Errorf("lost-answer request: %w", err)
	}
	if m.StatusCode >= 200 && m.StatusCode < 300 {
		return fmt.Errorf("lost-answer request was answered %d although the KDC answer was dropped", m.StatusCode)
	}
	if err := promiseCheckUsedUpRefusal(m, "lost-answer request"); err != nil {
		return err
	}
	if elapsed := tEnd.Sub(tStart); elapsed > 31*time.Second {
		return fmt.Errorf("lost-answer request was refused after %s, want within L=30s plus 1s", elapsed.Round(time.Millisecond))
	}
	if len(up.Requests()) != 0 {
		return fmt.Errorf("lost-answer request reached upstream")
	}
	proofs, err := promiseProofCount(ctx, k, "lost answer")
	if err != nil {
		return err
	}
	if proofs-baseProof < 1 {
		return fmt.Errorf("lost-answer attempt sent no proof to the KDC (relay saw %d, log delta %d)", relay.ProofRequests(), proofs-baseProof)
	}
	if got := relay.ProofRequests(); got < 1 {
		return fmt.Errorf("lost-answer KDC relay saw no proof request")
	}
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
		nowProofs, err := promiseProofCount(ctx, k, fmt.Sprintf("lost-answer pause request %d", i+1))
		if err != nil {
			return err
		}
		if nowProofs != proofs {
			return fmt.Errorf("lost-answer pause request %d: sent a new proof before the pause passed (proof lines %d -> %d); a lost answer still counts its sending; KDC tail: %s",
				i+1, proofs, nowProofs, k.LogTail(8))
		}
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
	finalProofs, err := promiseProofCount(ctx, k, "after lost-answer pause")
	if err != nil {
		return err
	}
	if finalProofs <= proofs {
		return fmt.Errorf("after lost-answer pause the right password did not reach the KDC with a proof (proof lines stayed %d)", finalProofs)
	}
	return nil
}

func runPromiseBreaker15AcceptedRefund(ctx context.Context, cc *CaseContext) error {
	const tries = 2
	const pause = 6 * time.Second
	const lifetime = time.Second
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
	pw, err := copyPasswordFile(k, "wrong-refund-a\n", 0o600)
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
	baseProof, err := promiseProofCount(ctx, k, "refund baseline")
	if err != nil {
		return err
	}
	// One rejected proof: count = 1, value marked.
	m, _, err := promiseRequest(p.Addr, testGET, 8*time.Second)
	if err != nil {
		return fmt.Errorf("refund first wrong request: %w", err)
	}
	if err := promiseCheckUsedUpRefusal(m, "refund first wrong request"); err != nil {
		return err
	}
	proofs1, err := promiseProofCount(ctx, k, "refund first wrong request")
	if err != nil {
		return err
	}
	if proofs1-baseProof != 1 {
		return fmt.Errorf("first wrong request sent %d proof(s), want 1", proofs1-baseProof)
	}
	// Accepted proof: the KDC grants a TGT, the TGS is disallowed so the
	// attempt still fails. The acceptance must take one off the proof count.
	if err := promiseWritePassword(pw, k.Password+"\n"); err != nil {
		return err
	}
	m, tAcceptedEnd, err := promiseRequest(p.Addr, testGET, 8*time.Second)
	if err != nil {
		return fmt.Errorf("accepted-proof request: %w", err)
	}
	if m.StatusCode >= 200 && m.StatusCode < 300 {
		return fmt.Errorf("accepted-proof request was forwarded although the service ticket was disallowed")
	}
	if err := promiseCheckUsedUpRefusal(m, "accepted-proof request"); err != nil {
		return err
	}
	proofs2, err := promiseProofCount(ctx, k, "accepted-proof request")
	if err != nil {
		return err
	}
	if proofs2-proofs1 != 1 {
		return fmt.Errorf("accepted-proof request sent %d proof(s), want 1 accepted proof", proofs2-proofs1)
	}
	// Wait for the short TGT to end, but stay well inside the pause of the
	// first rejected attempt so its count cannot have timed out.
	if wait := time.Until(tAcceptedEnd.Add(1500 * time.Millisecond)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	// With the acceptance taking one off the sending it added, the count is
	// still 1 after the accepted proof, so one more wrong proof reaches M=2
	// and is sent. A proxy that did not take one off was already at M and
	// blocks this proof.
	before, err := promiseProofCount(ctx, k, "post-accept wrong before")
	if err != nil {
		return err
	}
	if err := promiseWritePassword(pw, "wrong-refund-b\n"); err != nil {
		return err
	}
	m, _, err = promiseRequest(p.Addr, testGET, 8*time.Second)
	if err != nil {
		return fmt.Errorf("post-accept wrong request: %w", err)
	}
	if err := promiseCheckUsedUpRefusal(m, "post-accept wrong request"); err != nil {
		return err
	}
	after, err := promiseProofCount(ctx, k, "post-accept wrong after")
	if err != nil {
		return err
	}
	if after-before != 1 {
		return fmt.Errorf("the accepted proof did not give its place back: after one rejection and one accepted proof, the next wrong proof was blocked (proof lines %d -> %d), but the accepted sending itself must not consume one of -password-tries=%d; KDC tail: %s",
			before, after, tries, k.LogTail(8))
	}
	// The limit is now used up: one more request sends no proof.
	before, err = promiseProofCount(ctx, k, "after refund limit before")
	if err != nil {
		return err
	}
	if err := promiseWritePassword(pw, "wrong-refund-c\n"); err != nil {
		return err
	}
	m, _, err = promiseRequest(p.Addr, testGET, 8*time.Second)
	if err != nil {
		return fmt.Errorf("after refund limit request: %w", err)
	}
	if err := promiseCheckUsedUpRefusal(m, "after refund limit request"); err != nil {
		return err
	}
	after, err = promiseProofCount(ctx, k, "after refund limit after")
	if err != nil {
		return err
	}
	if after != before {
		return fmt.Errorf("after reaching -password-tries=%d the next request still sent a proof (%d -> %d)", tries, before, after)
	}
	return nil
}

func runPromiseBreaker15TriesOff(ctx context.Context, cc *CaseContext) error {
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
	baseProof, err := promiseProofCount(ctx, k, "tries-off baseline")
	if err != nil {
		return err
	}
	wrongs := []string{"wrong-off-a\n", "wrong-off-b\n"}
	const requests = 6
	for i := 0; i < requests; i++ {
		if err := promiseWritePassword(pw, wrongs[i%2]); err != nil {
			return err
		}
		before, err := promiseProofCount(ctx, k, fmt.Sprintf("tries-off request %d before", i+1))
		if err != nil {
			return err
		}
		m, _, err := promiseRequest(p.Addr, testGET, 8*time.Second)
		if err != nil {
			return fmt.Errorf("tries-off request %d: %w", i+1, err)
		}
		if m.StatusCode >= 200 && m.StatusCode < 300 {
			return fmt.Errorf("tries-off request %d with a wrong password was forwarded", i+1)
		}
		if err := promiseCheckUsedUpRefusal(m, fmt.Sprintf("tries-off request %d", i+1)); err != nil {
			return err
		}
		after, err := promiseProofCount(ctx, k, fmt.Sprintf("tries-off request %d after", i+1))
		if err != nil {
			return err
		}
		if after-before < 1 {
			return fmt.Errorf("-password-tries 0 must switch the proof limit off, but request %d sent no proof (proof lines stayed %d after %d wrong logins)",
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
	if proofs, err := promiseProofCount(ctx, k, "tries-off final"); err == nil && proofs <= baseProof+requests {
		return fmt.Errorf("-password-tries 0: right password did not send an accepted proof (proof lines %d, base %d, wrong requests %d)", proofs, baseProof, requests)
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
		if !strings.Contains(errText, "Usage of spnego-proxy:") {
			errs = append(errs, fmt.Errorf("%v: stderr has no usage; got %q", b.args, tailLines(errText, 4)))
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
	initialReqs := up.Requests()
	if len(initialReqs) == 0 {
		return errors.New("initial request did not reach upstream")
	}
	if _, err := verifyNegotiateHeader(k, initialReqs[0].Joined("Proxy-Authorization"), "initial request"); err != nil {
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
	beforeCONNECT := len(up.Requests())
	connectsBefore := promiseMethodCount(up.Requests(), "CONNECT")
	m, _, err = promiseRequest(p.Addr, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", 10*time.Second)
	if err != nil {
		return fmt.Errorf("CONNECT while KDC stopped: %w", err)
	}
	if err := promiseCheck407Refusal(m, "CONNECT after failed refresh while breaker opens"); err != nil {
		return err
	}
	afterCONNECT := up.Requests()
	if got := promiseMethodCount(afterCONNECT, "CONNECT") - connectsBefore; got != 2 {
		return fmt.Errorf("CONNECT after a failed refresh reached upstream %d time(s), want 2 (first try and second try with a new token from the held ticket)", got)
	}
	var connectTokens []string
	for _, r := range afterCONNECT[beforeCONNECT:] {
		if r.Method == "CONNECT" {
			connectTokens = append(connectTokens, strings.TrimPrefix(r.Joined("Proxy-Authorization"), "Negotiate "))
		}
	}
	if len(connectTokens) != 2 {
		return fmt.Errorf("recorded %d CONNECT tokens, want 2", len(connectTokens))
	}
	if connectTokens[0] == connectTokens[1] {
		return errors.New("CONNECT retry reused the first token; want a new authenticator from the held ticket")
	}
	for i, tok := range connectTokens {
		if _, err := verifyNegotiateHeader(k, "Negotiate "+tok, fmt.Sprintf("CONNECT transmission %d", i+1)); err != nil {
			return err
		}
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
	// The last GET's token is still valid and names the user: the held ticket
	// was not dropped when the breaker opened or when the 407 came.
	lastReqs := up.Requests()
	lastGET := lastReqs[len(lastReqs)-1]
	if _, err := verifyNegotiateHeader(k, lastGET.Joined("Proxy-Authorization"), "GET with breaker open"); err != nil {
		return err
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

func promiseWaitTGTReplacement(ctx context.Context, k *env.KDC, relay *env.KDCProxy, baseAS, baseRenew int, what string, timeout time.Duration) error {
	return promiseWaitFor(ctx, timeout, what, func() (bool, error) {
		as, err := k.ASReqs()
		if err != nil {
			return false, err
		}
		if as > baseAS {
			return true, nil
		}
		if relay != nil && relay.RenewGranted() > baseRenew {
			return true, nil
		}
		return false, nil
	})
}

func runPromiseBreaker6RefreshEarly(ctx context.Context, cc *CaseContext) error {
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
	baseAS, err := k.ASReqs()
	if err != nil {
		return err
	}
	baseRenew := relay.RenewGranted()
	if err := sleepCtx(ctx, time.Until(tResp.Add(lifetime*5/6+time.Second))); err != nil {
		return err
	}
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
	t0 := time.Now()
	m, _, err = promiseRequest(p.Addr, testGET, 5*time.Second)
	if err != nil {
		resume()
		resumed = true
		return fmt.Errorf("request past 5/6 with slow KDC was not forwarded before the KDC answered: %w", err)
	}
	elapsed := time.Since(t0)
	if err := breakerSuccess(m, up, 2, "request past 5/6 with slow KDC"); err != nil {
		resume()
		resumed = true
		return err
	}
	if elapsed > 3*time.Second {
		resume()
		resumed = true
		return fmt.Errorf("request past 5/6 took %s while the KDC was held, want forwarded at once from the held service ticket before the KDC answers", elapsed.Round(time.Millisecond))
	}
	resume()
	resumed = true
	if err := promiseWaitTGTReplacement(ctx, k, relay, baseAS, baseRenew,
		"new TGT after the request past 5/6 (new AS_REQ or granted renewal)", 8*time.Second); err != nil {
		return fmt.Errorf("%w; AS_REQ lines stuck at %d, granted renewals at %d; KDC tail: %s",
			err, baseAS, baseRenew, k.LogTail(8))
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
	baseAS, err := k.ASReqs()
	if err != nil {
		return err
	}
	baseRenewReq := relay.RenewRequests()
	baseRenewGranted := relay.RenewGranted()
	if err := sleepCtx(ctx, time.Until(tResp.Add(lifetime*5/6+time.Second))); err != nil {
		return err
	}
	m, _, err = promiseRequest(p.Addr, testGET, 8*time.Second)
	if err != nil {
		return fmt.Errorf("request past 5/6 with declined renewal: %w", err)
	}
	if err := breakerSuccess(m, up, 2, "request past 5/6 with declined renewal"); err != nil {
		return err
	}
	// No new request is sent: a login that follows a declined renewal must be
	// part of the same attempt.
	err = promiseWaitFor(ctx, 6*time.Second, "login after renewal was declined in the same attempt", func() (bool, error) {
		as, err := k.ASReqs()
		if err != nil {
			return false, err
		}
		return as > baseAS, nil
	})
	if err != nil {
		if relay.RenewRequests() > baseRenewReq {
			return fmt.Errorf("KDC declined the renewal (error 12) seen by the relay, but no login followed in the same attempt: AS_REQ lines stayed %d (renew requests %d, granted %d); KDC tail: %s",
				baseAS, relay.RenewRequests()-baseRenewReq, relay.RenewGranted()-baseRenewGranted, k.LogTail(8))
		}
		return fmt.Errorf("TGT was not replaced after the request past 5/6: no new AS_REQ and no granted renewal; KDC tail: %s", k.LogTail(8))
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
	baseAS, err := k.ASReqs()
	if err != nil {
		return err
	}
	baseRenew := relay.RenewGranted()
	if err := sleepCtx(ctx, time.Until(tResp.Add(lifetime*5/6+time.Second))); err != nil {
		return err
	}
	// The service ticket (6 s) ended long ago; the TGT is past 5/6 but still
	// usable. The ordinary attempt must renew or log in to replace the TGT.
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
	if err := promiseWaitTGTReplacement(ctx, k, relay, baseAS, baseRenew,
		"new TGT in the ordinary attempt after the service ticket ended", 3*time.Second); err != nil {
		return fmt.Errorf("%w: the ordinary attempt got a service ticket without replacing the TGT (no AS_REQ, no granted renewal); KDC tail: %s",
			err, k.LogTail(8))
	}
	return nil
}

// ---------------------------------------------------------------------------
// FEAT-RULE-35 / BREAKER-8 (B8)

func runPromiseBreaker8MissingFile(ctx context.Context, cc *CaseContext) error {
	const threshold = 2
	const cooldown = 10 * time.Second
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
	for i := 0; i < threshold+3; i++ {
		m, _, err := promiseRequest(p.Addr, testGET, 8*time.Second)
		if err != nil {
			return fmt.Errorf("missing-file request %d: %w", i+1, err)
		}
		if err := breakerRefusal(m, up, 0, fmt.Sprintf("missing-file request %d", i+1)); err != nil {
			return err
		}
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
	const cooldown = 3 * time.Second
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
	baseAS, err := k.ASReqs()
	if err != nil {
		return err
	}
	baseTGS, err := k.TGSReqs()
	if err != nil {
		return err
	}
	baseReqs := len(up.Requests())
	challenge.Store(true)
	const burst = 8
	burstStart := time.Now()
	for i := 0; i < burst; i++ {
		m, _, err := promiseRequest(p.Addr, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", 10*time.Second)
		if err != nil {
			return fmt.Errorf("challenge CONNECT %d: %w", i+1, err)
		}
		if err := promiseCheck407Refusal(m, fmt.Sprintf("challenge CONNECT %d", i+1)); err != nil {
			return err
		}
	}
	if err := sleepCtx(ctx, 150*time.Millisecond); err != nil {
		return err
	}
	reqs := up.Requests()
	if got := promiseMethodCount(reqs[baseReqs:], "CONNECT"); got != 2*burst {
		return fmt.Errorf("burst of %d challenged CONNECTs reached upstream %d time(s), want %d (first try and one second try each)", burst, got, 2*burst)
	}
	tokens := make([]string, 0, 2*burst)
	for _, r := range reqs[baseReqs:] {
		if r.Method == "CONNECT" {
			tokens = append(tokens, r.Joined("Proxy-Authorization"))
		}
	}
	for i := 0; i < burst; i++ {
		if tokens[2*i] == tokens[2*i+1] {
			return fmt.Errorf("challenged CONNECT %d reused its token on the second try", i+1)
		}
	}
	asNow, err := k.ASReqs()
	if err != nil {
		return err
	}
	tgsNow, err := k.TGSReqs()
	if err != nil {
		return err
	}
	if asNow != baseAS {
		return fmt.Errorf("a 407 caused a login while the TGT was good: AS_REQ lines %d -> %d", baseAS, asNow)
	}
	if d := tgsNow - baseTGS; d != 1 {
		return fmt.Errorf("burst of %d challenged CONNECTs caused %d TGS refresh request(s) in one -cb-timeout=%s window, want 1", burst, d, cooldown)
	}
	// A further CONNECT inside the same cooldown causes no another refresh.
	_, _, err = promiseRequest(p.Addr, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", 10*time.Second)
	if err != nil {
		return fmt.Errorf("challenge CONNECT inside cooldown: %w", err)
	}
	if err := sleepCtx(ctx, 150*time.Millisecond); err != nil {
		return err
	}
	tgsSame, _ := k.TGSReqs()
	asSame, _ := k.ASReqs()
	if tgsSame != tgsNow {
		return fmt.Errorf("a further 407 inside -cb-timeout=%s started another refresh (TGS_REQ %d -> %d), want at most one refresh in each cooldown",
			cooldown, tgsNow, tgsSame)
	}
	if asSame != asNow {
		return fmt.Errorf("a further 407 inside the cooldown caused a login (AS_REQ lines %d -> %d), want no login while the TGT is good", asNow, asSame)
	}
	// After the cooldown, a challenge may cause a new refresh, still without a
	// login, and still at most one in the new window.
	if wait := time.Until(burstStart.Add(cooldown + time.Second)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	_, _, err = promiseRequest(p.Addr, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", 10*time.Second)
	if err != nil {
		return fmt.Errorf("challenge CONNECT after cooldown: %w", err)
	}
	if err := sleepCtx(ctx, 150*time.Millisecond); err != nil {
		return err
	}
	tgsAfter, _ := k.TGSReqs()
	asAfter, _ := k.ASReqs()
	if d := tgsAfter - tgsNow; d > 1 {
		return fmt.Errorf("after -cb-timeout=%s one challenge caused %d refresh requests, want at most 1", cooldown, d)
	}
	if asAfter != asNow {
		return fmt.Errorf("after the cooldown a 407 caused a login while the TGT was good (AS_REQ lines %d -> %d)", asNow, asAfter)
	}
	return nil
}

func runPromiseBreaker16ConnectRetry(ctx context.Context, cc *CaseContext) error {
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
	if _, err := verifyNegotiateHeader(k, reqs[0].Joined("Proxy-Authorization"), "initial GET"); err != nil {
		return err
	}
	if err := promiseKillKDC(k); err != nil {
		return err
	}
	baseReqs := len(up.Requests())
	m, _, err = promiseRequest(p.Addr, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", 10*time.Second)
	if err != nil {
		return fmt.Errorf("CONNECT after KDC stopped: %w", err)
	}
	if err := promiseCheck407Refusal(m, "CONNECT after failed refresh"); err != nil {
		return err
	}
	after := up.Requests()
	connectReqs := make([]*Message, 0, 2)
	for _, r := range after[baseReqs:] {
		if r.Method == "CONNECT" {
			connectReqs = append(connectReqs, r)
		}
	}
	if len(connectReqs) != 2 {
		return fmt.Errorf("CONNECT whose refresh failed reached upstream %d time(s), want 2 (a second try with a new token from the held service ticket)", len(connectReqs))
	}
	t1 := connectReqs[0].Joined("Proxy-Authorization")
	t2 := connectReqs[1].Joined("Proxy-Authorization")
	if t1 == t2 {
		return errors.New("CONNECT retry after a failed refresh reused the first token; want a new authenticator from the held ticket")
	}
	if _, err := verifyNegotiateHeader(k, t1, "CONNECT first transmission"); err != nil {
		return err
	}
	if _, err := verifyNegotiateHeader(k, t2, "CONNECT second transmission"); err != nil {
		return err
	}
	return nil
}

func runPromiseBreaker16POST407(ctx context.Context, cc *CaseContext) error {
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
	baseAS, err := k.ASReqs()
	if err != nil {
		return err
	}
	baseTGS, err := k.TGSReqs()
	if err != nil {
		return err
	}
	baseReqs := len(up.Requests())
	challenged.Store(true)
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
	if err := sleepCtx(ctx, 150*time.Millisecond); err != nil {
		return err
	}
	asAfter, _ := k.ASReqs()
	tgsAfter, _ := k.TGSReqs()
	if asAfter != baseAS {
		return fmt.Errorf("POST meeting a 407 caused a login while the TGT was good (AS_REQ lines %d -> %d)", baseAS, asAfter)
	}
	if d := tgsAfter - baseTGS; d > 1 {
		return fmt.Errorf("POST meeting a 407 caused %d refresh requests, want at most 1 in -cb-timeout", d)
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
