package contract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// BREAKER-10:
//
//	"Given an open breaker, a stopped password, proofs that are used up, or an
//	 attempt that has not ended, then none of them delays, changes or ends:
//	 (a) an established tunnel;
//	 (b) a request that was already forwarded. For a CONNECT that ends when
//	     its 407 has been read. From then on BREAKER-16 decides, and the
//	     request can wait for an attempt. Other requests keep this
//	     protection;
//	 (c) a request that goes direct under -noproxy;"
//
// One proxy run opens the breaker while all three are in flight, then checks
// that the tunnel still carries bytes both ways, the forwarded response is
// delivered, and direct requests before and after the opening are answered.

const (
	b235HeldBody       = "OK"
	b235DirectBody     = "DIRECT-OK"
	b235TunnelTarget   = "example.com:443"
	b235TriggerTarget  = "example.org:443"
	b235PrimeGET       = "GET http://example.com/prime HTTP/1.1\r\nHost: example.com\r\n\r\n"
	b235HeldGET        = "GET http://example.com/held HTTP/1.1\r\nHost: example.com\r\n\r\n"
	b235OpenGET        = "GET http://example.com/open HTTP/1.1\r\nHost: example.com\r\n\r\n"
	b235DirectHeldPath = "/direct-held"
	b235DirectAfter    = "/direct-after"
)

type b235IndependenceObservation struct {
	TriggerTransmissions int
	TriggerStatus        int

	OpenStatus       int
	OpenHasChallenge bool
	OpenUpstreamHit  bool
	OpenKDCContacted bool

	TunnelEchoAfter bool

	ForwardedSeen   bool
	ForwardedStatus int
	ForwardedBody   string

	DirectBeforeStatus int
	DirectBeforeBody   string
	DirectAfterStatus  int
	DirectAfterBody    string
	DirectUpstreamHit  bool

	TokensValid bool
}

// judgeB235Independence decides the BREAKER-10(a,b,c) observation. Every
// field describes a fact collected by the live black-box case, so planted
// bad observations exercise the same judgement as the live case.
func judgeB235Independence(obs b235IndependenceObservation) error {
	var errs []error
	if obs.TriggerTransmissions < 2 {
		errs = append(errs, fmt.Errorf("breaker trigger: %d CONNECT transmission(s), want a retry after the 407", obs.TriggerTransmissions))
	}
	if obs.TriggerStatus != 200 {
		errs = append(errs, fmt.Errorf("breaker trigger: status %d, want the retried CONNECT accepted with 200", obs.TriggerStatus))
	}
	if obs.OpenStatus/100 != 5 {
		errs = append(errs, fmt.Errorf("credential request with an expired service ticket: status %d, want a 5xx breaker refusal to confirm the breaker opened", obs.OpenStatus))
	}
	if obs.OpenHasChallenge {
		errs = append(errs, errors.New("breaker refusal carried Proxy-Authenticate"))
	}
	if obs.OpenUpstreamHit {
		errs = append(errs, errors.New("request refused while the breaker was open still reached the upstream"))
	}
	if obs.OpenKDCContacted {
		errs = append(errs, errors.New("request refused while the breaker was open still contacted the KDC"))
	}
	if !obs.TunnelEchoAfter {
		errs = append(errs, errors.New("BREAKER-10(a): established tunnel did not echo after the breaker opened"))
	}
	if !obs.ForwardedSeen {
		errs = append(errs, errors.New("BREAKER-10(b): request was not forwarded before the breaker opened"))
	}
	if obs.ForwardedStatus != 200 || obs.ForwardedBody != b235HeldBody {
		errs = append(errs, fmt.Errorf("BREAKER-10(b): already forwarded request got %d %q, want 200 %q", obs.ForwardedStatus, obs.ForwardedBody, b235HeldBody))
	}
	if obs.DirectBeforeStatus != 200 || obs.DirectBeforeBody != b235DirectBody {
		errs = append(errs, fmt.Errorf("BREAKER-10(c): direct request in flight across opening got %d %q, want 200 %q", obs.DirectBeforeStatus, obs.DirectBeforeBody, b235DirectBody))
	}
	if obs.DirectAfterStatus != 200 || obs.DirectAfterBody != b235DirectBody {
		errs = append(errs, fmt.Errorf("BREAKER-10(c): direct request after opening got %d %q, want 200 %q", obs.DirectAfterStatus, obs.DirectAfterBody, b235DirectBody))
	}
	if obs.DirectUpstreamHit {
		errs = append(errs, errors.New("direct request was forwarded to the upstream instead of going direct under -noproxy"))
	}
	if !obs.TokensValid {
		errs = append(errs, errors.New("upstream requests before the breaker opened did not each carry a valid token with a fresh authenticator"))
	}
	return errors.Join(errs...)
}

type b235Record struct {
	auth string
}

type b235UpstreamState struct {
	mu          sync.Mutex
	records     []b235Record
	trigger     int
	directHit   bool
	heldOnce    sync.Once
	heldSeen    chan struct{}
	releaseHeld chan struct{}
}

func newB235UpstreamState() *b235UpstreamState {
	return &b235UpstreamState{
		heldSeen:    make(chan struct{}),
		releaseHeld: make(chan struct{}),
	}
}

func (s *b235UpstreamState) snapshot() ([]b235Record, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	recs := append([]b235Record(nil), s.records...)
	return recs, s.trigger, s.directHit
}

func b235UpstreamHandler(s *b235UpstreamState) func(net.Conn) {
	return func(conn net.Conn) {
		br := bufio.NewReader(conn)
		for {
			req, err := ReadRequest(br, false)
			if err != nil {
				return
			}
			trigger := 0
			s.mu.Lock()
			s.records = append(s.records, b235Record{
				auth: req.Joined("Proxy-Authorization"),
			})
			if req.Method == "CONNECT" && req.Target == b235TriggerTarget {
				s.trigger++
				trigger = s.trigger
			}
			if strings.Contains(req.Target, http234Loopback()) {
				s.directHit = true
			}
			s.mu.Unlock()

			if req.Method == "CONNECT" {
				if req.Target == b235TriggerTarget {
					if trigger == 1 {
						if err := writeAllConn(conn, promise407Response()); err != nil {
							return
						}
						continue
					}
					if err := writeAllConn(conn, []byte("HTTP/1.1 200 OK\r\n\r\n")); err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, br)
					return
				}
				if err := writeAllConn(conn, []byte("HTTP/1.1 200 OK\r\n\r\n")); err != nil {
					return
				}
				buf := make([]byte, 4096)
				for {
					n, rerr := br.Read(buf)
					if n > 0 {
						if werr := writeAllConn(conn, buf[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						return
					}
				}
			}

			if strings.HasSuffix(req.Target, "/held") {
				s.heldOnce.Do(func() { close(s.heldSeen) })
				<-s.releaseHeld
			}
			if err := writeAllConn(conn, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")); err != nil {
				return
			}
		}
	}
}

func b235DirectHandler(seen chan struct{}, seenOnce *sync.Once, release <-chan struct{}) func(net.Conn) {
	return func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		br := bufio.NewReader(conn)
		req, err := ReadRequest(br, false)
		if err != nil {
			return
		}
		if strings.HasSuffix(req.Target, b235DirectHeldPath) {
			seenOnce.Do(func() { close(seen) })
			<-release
		}
		_ = writeAllConn(conn, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(b235DirectBody), b235DirectBody)))
	}
}

func b235DirectGET(addr, path string) string {
	return fmt.Sprintf("GET http://%s%s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, path, addr)
}

type b235ClientResult struct {
	m   *Message
	err error
}

func b235StartClient(addr, req string, timeout time.Duration) <-chan b235ClientResult {
	ch := make(chan b235ClientResult, 1)
	go func() {
		m, _, err := promiseRequest(addr, req, timeout)
		ch <- b235ClientResult{m: m, err: err}
	}()
	return ch
}

func b235WaitClient(ch <-chan b235ClientResult, timeout time.Duration, what string) (b235ClientResult, error) {
	select {
	case res := <-ch:
		if res.err != nil {
			return res, fmt.Errorf("%s: %w", what, res.err)
		}
		return res, nil
	case <-time.After(timeout):
		return b235ClientResult{}, fmt.Errorf("%s: no response within %s", what, timeout)
	}
}

func b235Echo(conn net.Conn, br *bufio.Reader, payload string, timeout time.Duration) error {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	if _, err := io.WriteString(conn, payload); err != nil {
		return fmt.Errorf("write tunnel bytes: %w", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(br, buf); err != nil {
		return fmt.Errorf("read tunnel echo: %w", err)
	}
	if string(buf) != payload {
		return fmt.Errorf("tunnel echo got %q, want %q", string(buf), payload)
	}
	return nil
}

func runB235Independence(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()

	if err := breakerKadmin(ctx, k, "modprinc -maxlife 6s "+k.SPN); err != nil {
		return notMeasured("short service life: %w", err)
	}

	upState := newB235UpstreamState()
	upAddr, stopUp, err := startRawTarget(b235UpstreamHandler(upState))
	if err != nil {
		return err
	}
	defer stopUp()
	releaseHeld := sync.OnceFunc(func() { close(upState.releaseHeld) })
	defer releaseHeld()

	directSeen := make(chan struct{})
	var directOnce sync.Once
	releaseDirectCh := make(chan struct{})
	releaseDirect := sync.OnceFunc(func() { close(releaseDirectCh) })
	targetAddr, stopTarget, err := startRawTarget(b235DirectHandler(directSeen, &directOnce, releaseDirectCh))
	if err != nil {
		return err
	}
	defer stopTarget()
	defer releaseDirect()

	p, err := cc.startProxyNoProofLimit(ctx, k, upAddr,
		"-cb-threshold", "1",
		"-cb-timeout", "30s",
		"-noproxy", http234Loopback(),
		"-connect-ports", "*")
	if err != nil {
		return err
	}
	defer p.Stop()

	tPrime := time.Now()
	m, _, err := promiseRequest(p.Addr, b235PrimeGET, 10*time.Second)
	if err != nil {
		return fmt.Errorf("prime service ticket: %w", err)
	}
	if m.StatusCode != 200 || string(m.Body) != b235HeldBody {
		return fmt.Errorf("prime service ticket: got %d %q, want 200 %q", m.StatusCode, string(m.Body), b235HeldBody)
	}

	primed := time.Now()
	tunnelConn, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("dial tunnel: %w", err)
	}
	defer tunnelConn.Close()
	if _, err := io.WriteString(tunnelConn, "CONNECT "+b235TunnelTarget+" HTTP/1.1\r\nHost: "+b235TunnelTarget+"\r\n\r\n"); err != nil {
		return fmt.Errorf("write tunnel CONNECT: %w", err)
	}
	_ = tunnelConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	tunnelBR := bufio.NewReader(tunnelConn)
	tunnelResp, err := ReadResponse(tunnelBR, true)
	_ = tunnelConn.SetReadDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("read tunnel CONNECT response: %w", err)
	}
	if tunnelResp.StatusCode != 200 {
		return fmt.Errorf("tunnel CONNECT status: got %d, want 200", tunnelResp.StatusCode)
	}
	if err := b235Echo(tunnelConn, tunnelBR, "tunnel-before", 3*time.Second); err != nil {
		return fmt.Errorf("tunnel before breaker: %w", err)
	}

	heldCh := b235StartClient(p.Addr, b235HeldGET, 20*time.Second)
	select {
	case <-upState.heldSeen:
	case <-time.After(5 * time.Second):
		return errors.New("held request was not forwarded to the upstream before the breaker opened")
	case <-ctx.Done():
		return ctx.Err()
	}

	directHeldCh := b235StartClient(p.Addr, b235DirectGET(targetAddr, b235DirectHeldPath), 20*time.Second)
	select {
	case <-directSeen:
	case <-time.After(5 * time.Second):
		return errors.New("held direct request did not reach the direct target")
	case <-ctx.Done():
		return ctx.Err()
	}

	// The 407 refresh uses the held TGT and meets a scripted TGS error. With
	// -cb-threshold 1 its failure opens the breaker. The CONNECT itself still
	// retries with the held service ticket under BREAKER-16.
	relay.SetServiceError(12)
	triggerReq := "CONNECT " + b235TriggerTarget + " HTTP/1.1\r\nHost: " + b235TriggerTarget + "\r\n\r\n"
	m, _, err = promiseRequest(p.Addr, triggerReq, 15*time.Second)
	if err != nil {
		return fmt.Errorf("breaker trigger CONNECT: %w", err)
	}
	// The grant falls between the start and end of the prime request.
	// A port can retire a six-second ticket one second early. Allow for
	// the whole second of granularity in the grant time as well.
	if time.Since(tPrime) >= 4*time.Second {
		return notMeasured("cannot establish that the ticket was still usable during the challenge")
	}
	triggerStatus := m.StatusCode

	// Let the 6 s service ticket end. The TGT stays usable, so a new request
	// would reach the KDC unless the breaker is open.
	if err := sleepCtx(ctx, time.Until(primed.Add(7250*time.Millisecond))); err != nil {
		return err
	}
	relayCounts := countKDC(relay)
	recsBefore, _, _ := upState.snapshot()
	m, _, openErr := promiseRequest(p.Addr, b235OpenGET, 8*time.Second)
	openStatus := 0
	openHasChallenge := false
	if openErr == nil {
		openStatus = m.StatusCode
		openHasChallenge = len(m.Values("Proxy-Authenticate")) != 0
	}
	if err := sleepCtx(ctx, 150*time.Millisecond); err != nil {
		return err
	}
	openKDCContacted := countKDC(relay) != relayCounts
	recsAfter, triggerCount, directUpstreamHit := upState.snapshot()
	openUpstreamHit := len(recsAfter) != len(recsBefore)

	tunnelAfter := b235Echo(tunnelConn, tunnelBR, "tunnel-after", 3*time.Second) == nil

	releaseHeld()
	forwarded := b235IndependenceObservation{ForwardedSeen: true}
	heldRes, heldErr := b235WaitClient(heldCh, 5*time.Second, "already forwarded request")
	if heldErr == nil {
		forwarded.ForwardedStatus = heldRes.m.StatusCode
		forwarded.ForwardedBody = string(heldRes.m.Body)
	}

	releaseDirect()
	directHeldRes, directHeldErr := b235WaitClient(directHeldCh, 5*time.Second, "direct request in flight across opening")
	if directHeldErr == nil {
		forwarded.DirectBeforeStatus = directHeldRes.m.StatusCode
		forwarded.DirectBeforeBody = string(directHeldRes.m.Body)
	}
	directAfterResp, _, directAfterErr := promiseRequest(p.Addr, b235DirectGET(targetAddr, b235DirectAfter), 8*time.Second)
	if directAfterErr == nil {
		forwarded.DirectAfterStatus = directAfterResp.StatusCode
		forwarded.DirectAfterBody = string(directAfterResp.Body)
	}

	book := newTokenBook(k)
	tokensValid := true
	for i, rec := range recsAfter {
		if _, err := book.read(rec.auth, fmt.Sprintf("upstream request %d", i+1)); err != nil {
			tokensValid = false
			break
		}
	}

	return judgeB235Independence(b235IndependenceObservation{
		TriggerTransmissions: triggerCount,
		TriggerStatus:        triggerStatus,
		OpenStatus:           openStatus,
		OpenHasChallenge:     openHasChallenge,
		OpenUpstreamHit:      openUpstreamHit,
		OpenKDCContacted:     openKDCContacted,
		TunnelEchoAfter:      tunnelAfter,
		ForwardedSeen:        forwarded.ForwardedSeen,
		ForwardedStatus:      forwarded.ForwardedStatus,
		ForwardedBody:        forwarded.ForwardedBody,
		DirectBeforeStatus:   forwarded.DirectBeforeStatus,
		DirectBeforeBody:     forwarded.DirectBeforeBody,
		DirectAfterStatus:    forwarded.DirectAfterStatus,
		DirectAfterBody:      forwarded.DirectAfterBody,
		DirectUpstreamHit:    directUpstreamHit,
		TokensValid:          tokensValid,
	})
}

func init() {
	registerCoded(CodedCase{
		ID:        "breaker235-independence",
		Catalogue: "FEAT-RULE-32",
		Catches:   "delays, changes or ends an established tunnel, an already forwarded request or a direct -noproxy request when the breaker opens",
		Parallel:  true,
		Run:       runB235Independence,
	})
}
