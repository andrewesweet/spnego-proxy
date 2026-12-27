package contract

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// Library-4 cases for contract v2.3.4: a KDC error reply is not a connection
// failure, failover keeps one attempt's place in the breaker count, and it
// keeps the original deadline L.

const (
	libraryAttemptLimit     = 30 * time.Second
	libraryAttemptTolerance = time.Second
)

func init() {
	for _, c := range []CodedCase{
		{
			ID: "library-kdc-error-reply", Catalogue: "FEAT-RULE-53", Parallel: true,
			Catches: "treats a KDC error reply as a connection failure and tries another listed KDC",
			Run:     libraryKDCFailoverError,
		},
		{
			ID: "library-kdc-failover-count", Catalogue: "FEAT-RULE-53", Parallel: true,
			Catches: "counts each failed listed KDC as a separate failure in the breaker count",
			Run:     libraryKDCFailoverCount,
		},
		{
			ID: "library-kdc-failover-deadline", Catalogue: "FEAT-RULE-53", Parallel: true,
			Catches: "restarts the attempt deadline L when it fails over to another listed KDC",
			Run:     libraryKDCFailoverDeadline,
		},
	} {
		registerCoded(c)
	}
}

func libraryLoopback(port int) string {
	return net.JoinHostPort(net.IPv4(127, 0, 0, 1).String(), strconv.Itoa(port))
}

// librarySetKDCList replaces the single kdc line with a list for the client.
func librarySetKDCList(k *env.KDC, addrs []string) error {
	data, err := os.ReadFile(k.Krb5Conf)
	if err != nil {
		return notMeasured("read KDC profile: %w", err)
	}
	lines := strings.Split(string(data), "\n")
	replaced := false
	for i, line := range lines {
		key, _, _ := strings.Cut(line, "=")
		switch strings.TrimSpace(key) {
		case "primary_kdc", "master_kdc", "admin_server":
			return notMeasured("unexpected named primary in client profile")
		case "kdc":
			if replaced {
				return notMeasured("unexpected extra KDC in client profile")
			}
		default:
			continue
		}
		list := make([]string, len(addrs))
		for j, addr := range addrs {
			list[j] = " kdc = " + addr
		}
		lines[i] = strings.Join(list, "\n")
		replaced = true
	}
	if !replaced {
		return notMeasured("missing kdc line in the test profile")
	}
	path := filepath.Join(k.Dir, "client.conf")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		return notMeasured("write KDC list: %w", err)
	}
	k.Krb5Conf = path
	return nil
}

func libraryTwoRelays(k *env.KDC, opts env.KDCProxyOptions) ([]*env.KDCProxy, error) {
	relays := make([]*env.KDCProxy, 0, 2)
	for range 2 {
		relay, err := k.Script(opts)
		if err != nil {
			libraryCloseRelays(relays)
			return nil, notMeasured("start KDC relay: %w", err)
		}
		relays = append(relays, relay)
	}
	addrs := []string{libraryLoopback(relays[0].Port()), libraryLoopback(relays[1].Port())}
	if err := librarySetKDCList(k, addrs); err != nil {
		libraryCloseRelays(relays)
		return nil, err
	}
	return relays, nil
}

func libraryCloseRelays(relays []*env.KDCProxy) {
	for _, relay := range relays {
		relay.Close()
	}
}

// Both times are measured from the first AS message. A zero other
// means only one relay was contacted, regardless of copies.
type errorTiming struct{ answer, other time.Duration }

func judgeErrorTiming(a, b errorTiming) error {
	const margin = 40 * time.Millisecond
	if a.other == 0 && b.other == 0 {
		return nil
	}
	if a.other > 0 && b.other > 0 {
		if a.other < a.answer && b.other < b.answer {
			return nil
		}
		// A fixed resend timer need not depend on either answer.
		if (a.other - b.other).Abs() <= margin {
			return nil
		}
		if a.other > a.answer && b.other > b.answer && b.answer-a.answer > 3*margin &&
			((a.other-a.answer)-(b.other-b.answer)).Abs() <= margin {
			return fmt.Errorf("second KDC followed error 6 in both runs: replies at %s and %s, second AS at %s and %s", a.answer, b.answer, a.other, b.other)
		}
	}
	return notMeasured("cannot separate failover from a timed copy: replies at %s and %s, second AS at %s and %s", a.answer, b.answer, a.other, b.other)
}

func libraryFailoverDeadlineError(elapsed time.Duration) error {
	if elapsed > libraryAttemptLimit+libraryAttemptTolerance {
		return fmt.Errorf("request after failover answered after %s, want within %s plus %s tolerance (L)",
			elapsed.Round(time.Millisecond), libraryAttemptLimit, libraryAttemptTolerance)
	}
	return nil
}

// Move the release of error 6 without crossing the short reference
// variant's 350 ms timeout. The client profile names no primary.
func libraryKDCFailoverError(ctx context.Context, cc *CaseContext) error {
	var trials [2]errorTiming
	for i, d := range []time.Duration{60 * time.Millisecond, 260 * time.Millisecond} {
		if err := observeKDCError(ctx, cc, d, &trials[i]); err != nil {
			return err
		}
	}
	return judgeErrorTiming(trials[0], trials[1])
}

func observeKDCError(ctx context.Context, cc *CaseContext, delay time.Duration, trial *errorTiming) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	relays, err := libraryTwoRelays(k, env.KDCProxyOptions{})
	if err != nil {
		return err
	}
	defer libraryCloseRelays(relays)
	for _, r := range relays {
		r.SetDelay(delay)
	}
	up, err := StartRecordingUpstream()
	if err != nil {
		return notMeasured("start upstream: %w", err)
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-user", "unknown-user", "-cb-threshold", "10")
	if err != nil {
		return err
	}
	defer p.Stop()
	m, _, err := promiseRequest(p.Addr, testGET, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("request with KDC error reply: %w", err)
	}
	if len(up.Requests()) != 0 {
		return errors.New("forwarded a request after a KDC error reply")
	}
	first, answer := relays[0].FirstAS()
	other, secondAnswer := relays[1].FirstAS()
	if first.IsZero() || !other.IsZero() && other.Before(first) {
		first, other, answer = other, first, secondAnswer
	}
	if answer.IsZero() {
		return notMeasured("first relay did not release error 6 before refusal")
	}
	trial.answer = answer.Sub(first)
	if !other.IsZero() {
		trial.other = other.Sub(first)
	}
	if err := cc.refused(m, "KDC error reply", 500, 0, ""); err != nil {
		return err
	}
	return libraryRefusal(m, k)
}

// libraryKDCFailoverCount lists two refused ports and sets the breaker
// threshold to two. One request fails over inside one attempt, so its count
// stays at one and its refusal waits one second. A second request opens it.
func libraryKDCFailoverCount(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var addrs []string
	for range 2 {
		port, err := env.FreePort()
		if err != nil {
			return notMeasured("choose refused port: %w", err)
		}
		release, err := env.HoldPort(port)
		if err != nil {
			return notMeasured("reserve refused port: %w", err)
		}
		defer release()
		addrs = append(addrs, libraryLoopback(port))
	}
	if err := librarySetKDCList(k, addrs); err != nil {
		return err
	}
	up, err := StartRecordingUpstream()
	if err != nil {
		return notMeasured("start upstream: %w", err)
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-cb-threshold", "2", "-cb-timeout", "60s")
	if err != nil {
		return err
	}
	defer p.Stop()
	for i, wait := range []time.Duration{time.Second, 60 * time.Second} {
		m, _, err := promiseRequest(p.Addr, testGET, promiseAttemptTimeout)
		if err != nil {
			return fmt.Errorf("failed attempt %d: %w", i+1, err)
		}
		if len(up.Requests()) != 0 {
			return errors.New("forwarded without a ticket across refused KDCs")
		}
		if err := libraryRefusal(m, k); err != nil {
			return err
		}
		label := fmt.Sprintf("attempt %d across two refused KDCs", i+1)
		if err := cc.refused(m, label, 503, wait, ""); err != nil {
			return err
		}
	}
	return nil
}

// libraryKDCFailoverDeadline lists a blackholed connection and a KDC that
// withholds its answer. The dial to the blackhole fails at the proxy's own
// per-address timeout, after which it can try the second KDC. The attempt must
// still end within L=30s plus tolerance from the request, not start a new L
// after the connection failure. A proxy that ends earlier is allowed.
func libraryKDCFailoverDeadline(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	relay, err := k.Script(env.KDCProxyOptions{})
	if err != nil {
		return notMeasured("start KDC relay: %w", err)
	}
	defer relay.Close()
	relay.SetDelay(60 * time.Second)
	blocked, err := silentLoopback(false)
	if err != nil {
		return notMeasured("blackholed KDC address: %w", err)
	}
	defer blocked.Close()
	if err := librarySetKDCList(k, []string{blocked.Addr(), libraryLoopback(relay.Port())}); err != nil {
		return err
	}
	up, err := StartRecordingUpstream()
	if err != nil {
		return notMeasured("start upstream: %w", err)
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-cb-threshold", "10")
	if err != nil {
		return err
	}
	defer p.Stop()

	start := time.Now()
	m, end, err := promiseRequest(p.Addr, testGET, 45*time.Second)
	if err != nil {
		return fmt.Errorf("request across blackholed KDC: %w", err)
	}
	if m == nil {
		return errors.New("request across blackholed KDC: no response")
	}
	if len(up.Requests()) != 0 {
		return errors.New("forwarded without a ticket when no KDC answered")
	}
	if err := libraryRefusal(m, k); err != nil {
		return err
	}
	if err := cc.refused(m, "failover deadline", 503, time.Second, ""); err != nil {
		return err
	}
	return libraryFailoverDeadlineError(end.Sub(start))
}
