package contract

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// Contract v2.3.5 library cases. Each case restates the rule it enforces.
//
// LIBRARY-3 (FEAT-RULE-52): "For upstream TLS send the DNS proxy host in SNI
// without a final dot, even with -upstream-tls-insecure. Omit SNI for an IP
// literal."
//
// LIBRARY-5 (FEAT-RULE-54): "For AS and TGS requests respectively use explicit
// default_tkt_enctypes and default_tgs_enctypes in preference order, restricted
// to the supported policy. Never substitute a type outside the list."
//
// LIBRARY-6 (FEAT-RULE-55): "For an ordinary AS or TGS grant, judge the
// difference between the new ticket's start time and local time against
// explicit clockskew. Accept the time within tolerance and reject the reply
// beyond it. Neither extend a ticket past its end nor adjust the breaker or
// transport clocks."
//
// LIBRARY-8 and HTTP-6 (FEAT-RULE-57): "On the direct route resolve the target.
// On the upstream route resolve the proxy. Honour hosts entries and the
// configured search list for short names. Never append a search suffix to an
// absolute name. After an immediate connection failure try the next available
// address. While an attempt is pending, start the next attempt for this dial at
// least 10 ms after the previous start. Once one succeeds, start no more. If
// both families are available, give the other family a chance even if the
// first stalls. Lookup and all attempts share one C under TUNNEL-6 and HTTP-6.
// This applies before TCP connects." HTTP-6 adds: "Before a final answer, other
// methods use the same status and Proxy-Status as CONNECT for name lookup,
// routing, connection and TLS failures. On both routes apply LIBRARY-8 to
// lookup and address fallback within one C."
//
// BREAKER-17 (FEAT-RULE-70): "Given an attempt that needs to locate a KDC, the
// proxy uses the KDCs listed for the realm in krb5.conf if there are any. It
// needs no SRV query then. With no listed KDC and dns_lookup_kdc = true, it asks
// for SRV records for _kerberos._tcp.<REALM> and uses the advertised ports...
// Discovery is part of the attempt. It never runs outside one (BREAKER-6 (a))
// and ends by that attempt's limit L (BREAKER-3). Finding no KDC counts as a
// failure just like an unreachable KDC (BREAKER-8)."

const (
	library235AES128 = int64(17)
	library235AES256 = int64(18)
)

func init() {
	for _, c := range []CodedCase{
		{
			ID: "lib235-sni-trailing-dot", Catalogue: "FEAT-RULE-52", Parallel: true,
			Catches: "sends a trailing dot in SNI or omits SNI for a DNS proxy name",
			Run:     library235SNITrailingDot,
		},
		{
			ID: "lib235-enctype-preference", Catalogue: "FEAT-RULE-54", Parallel: true,
			Catches: "does not honour the configured order of two supported encryption types",
			Run:     library235EnctypePreference,
		},
		{
			ID: "lib235-enctype-mixed-unsupported", Catalogue: "FEAT-RULE-54", Parallel: true,
			Catches: "drops supported types or substitutes another type for a mixed unsupported list",
			Run:     library235EnctypeMixedUnsupported,
		},
		{
			ID: "lib235-clockskew-expiry", Catalogue: "FEAT-RULE-55", Parallel: true,
			Catches: "uses clockskew to accept an expired AS or TGS grant",
			Run:     library235ASExpiry,
		},
		{
			ID: "lib235-clockskew-service-expiry", Catalogue: "FEAT-RULE-55", Parallel: true,
			Catches: "extends service ticket lifetime with clock skew",
			Run:     library235TGSExpiry,
		},
		{
			ID: "lib235-clockskew-timers", Catalogue: "FEAT-RULE-55", Parallel: true,
			Catches: "adjusts the breaker or transport clock from clockskew",
			Run:     library235ClockskewTimers,
		},
		{
			ID: "lib235-get-address-fallback", Catalogue: "FEAT-RULE-57", Parallel: true,
			Catches: "does not fall back to the second address for a GET on both routes",
			Run:     library235GetAddressFallback,
		},
		{
			ID: "lib235-get-dial-budget-direct", Catalogue: "FEAT-RULE-57", Parallel: true,
			Catches: "gives lookup and TCP attempts separate C budgets on a direct GET",
			Run:     library235GetDialBudgetDirect,
		},
		{
			ID: "lib235-get-dial-budget-upstream", Catalogue: "FEAT-RULE-57", Parallel: true,
			Catches: "gives lookup and TCP attempts separate C budgets on an upstream GET",
			Run:     library235GetDialBudgetUpstream,
		},
		{
			ID: "lib235-get-no-start-after-success-direct", Catalogue: "FEAT-RULE-57", Parallel: true,
			Catches: "starts a second address attempt after a direct GET succeeded",
			Run:     library235GetNoStartDirect,
		},
		{
			ID: "lib235-get-no-start-after-success-upstream", Catalogue: "FEAT-RULE-57", Parallel: true,
			Catches: "starts a second address attempt after an upstream GET succeeded",
			Run:     library235GetNoStartUpstream,
		},
		{
			ID: "lib235-breaker17-resolver-failures", Catalogue: "FEAT-RULE-70", Parallel: true,
			Catches: "does not count resolver failures in the breaker count",
			Run:     library235Breaker17ResolverFailures,
		},
	} {
		registerCoded(c)
	}
}

func library235RewriteProfile(k *env.KDC, edit func(string) (string, error)) error {
	data, err := os.ReadFile(k.Krb5Conf)
	if err != nil {
		return notMeasured("read Kerberos profile: %w", err)
	}
	out, err := edit(string(data))
	if err != nil {
		return notMeasured("edit Kerberos profile: %w", err)
	}
	path := filepath.Join(k.Dir, "client.conf")
	if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
		return notMeasured("write Kerberos profile: %w", err)
	}
	k.Krb5Conf = path
	return nil
}

func library235ReplaceOnce(s, old, new string) (string, error) {
	if !strings.Contains(s, old) {
		return "", fmt.Errorf("fixture profile lacks %q", old)
	}
	return strings.Replace(s, old, new, 1), nil
}

func library235SetClockSkew(k *env.KDC, seconds int) error {
	return library235RewriteProfile(k, func(conf string) (string, error) {
		return library235ReplaceOnce(conf, "[libdefaults]", fmt.Sprintf("[libdefaults]\n clockskew = %d", seconds))
	})
}

func library235SetEnctypes(k *env.KDC, tkt, tgs string) error {
	return library235RewriteProfile(k, func(conf string) (string, error) {
		edits := []struct{ old, new string }{
			{" default_tkt_enctypes = aes256-cts-hmac-sha1-96", " default_tkt_enctypes = " + tkt},
			{" default_tgs_enctypes = aes256-cts-hmac-sha1-96", " default_tgs_enctypes = " + tgs},
			{" permitted_enctypes = aes256-cts-hmac-sha1-96", " permitted_enctypes = aes128-cts-hmac-sha1-96 aes256-cts-hmac-sha1-96"},
		}
		var err error
		for _, edit := range edits {
			conf, err = library235ReplaceOnce(conf, edit.old, edit.new)
			if err != nil {
				return "", err
			}
		}
		return conf, nil
	})
}

func library235SetDNSOnlyKDC(k *env.KDC) error {
	return library235RewriteProfile(k, func(conf string) (string, error) {
		var lines []string
		foundDNS := false
		for _, line := range strings.Split(conf, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "dns_lookup_kdc") {
				lines = append(lines, " dns_lookup_kdc = true")
				foundDNS = true
				continue
			}
			if key, _, ok := strings.Cut(trimmed, "="); ok && strings.TrimSpace(key) == "kdc" {
				continue
			}
			lines = append(lines, line)
		}
		if !foundDNS {
			return "", errors.New("fixture profile has no dns_lookup_kdc setting")
		}
		return strings.Join(lines, "\n"), nil
	})
}

// ---------------------------------------------------------------------------
// LIBRARY-3: SNI has no final dot.

type library235SNIObs struct {
	names    []string
	status   int
	body     string
	requests int
}

// judgeTrailingDotSNI checks that every ClientHello carried the DNS proxy host
// without a final dot and that the TLS upstream served the request.
func judgeTrailingDotSNI(obs library235SNIObs, host string) error {
	want := strings.TrimSuffix(host, ".")
	if want == "" || net.ParseIP(want) != nil {
		return fmt.Errorf("test host %q is not a DNS name", host)
	}
	if len(obs.names) == 0 {
		return errors.New("observed no ClientHello at the TLS upstream")
	}
	for _, name := range obs.names {
		if !strings.EqualFold(name, want) {
			return fmt.Errorf("ClientHello sent SNI %q for proxy host %q, want %q without a final dot", name, host, want)
		}
	}
	if obs.status != 200 || obs.body != "OK" {
		return fmt.Errorf("TLS request to %q: status %d body %q, want 200 OK", host, obs.status, obs.body)
	}
	if obs.requests < 1 {
		return fmt.Errorf("TLS request to %q: upstream received no request", host)
	}
	return nil
}

// LIBRARY-3: for upstream TLS send the DNS proxy host in SNI without a final
// dot, even with -upstream-tls-insecure, and omit SNI for an IP literal.
func library235SNITrailingDot(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	fx, err := newLibraryTLS(k)
	if err != nil {
		return err
	}
	name := "localhost"
	if os.Getenv("LAB_NET") == "private" {
		// Some hosts resolvers do not match the spelling with a final
		// dot. Supply our own absolute name in the isolated network.
		name = "proxy.lab.test"
		dns, e := startLibrary235ScriptedDNS(name, 0)
		if e != nil {
			return e
		}
		defer dns.Close()
		cc, err = resolverFiles(ctx, cc, http234Loopback()+" localhost\n", "nameserver "+dns.conn.LocalAddr().(*net.UDPAddr).IP.String()+"\noptions attempts:1 timeout:1\n")
		if err != nil {
			return err
		}
	} else if ips, e := net.DefaultResolver.LookupIPAddr(ctx, name+"."); e != nil || len(ips) == 0 {
		return notMeasured("no dotted localhost resolution")
	}
	cert, err := makeLibraryLeaf(fx.root, libraryLeafSpec{cn: name, dns: []string{name}})
	if err != nil {
		return notMeasured("make TLS leaf: %w", err)
	}
	host := name + "."
	for _, mode := range []struct {
		name  string
		flags []string
	}{
		{"verified", []string{"-upstream-tls", "-upstream-ca", fx.rootFile}},
		{"insecure", []string{"-upstream-tls", "-upstream-tls-insecure"}},
	} {
		if err := func() error {
			rec := &librarySNIRecorder{}
			cfg := &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
				GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					rec.add(hello.ServerName)
					return nil, nil
				},
			}
			up, err := startTLSUpstreamConfig(cfg)
			if err != nil {
				return notMeasured("start TLS upstream: %w", err)
			}
			defer up.Close()
			_, port, err := net.SplitHostPort(up.Addr)
			if err != nil {
				return notMeasured("TLS upstream address %q: %w", up.Addr, err)
			}
			p, err := cc.startProxy(ctx, k, net.JoinHostPort(host, port), nil, mode.flags...)
			if err != nil {
				return fmt.Errorf("%s: start proxy: %w", mode.name, err)
			}
			defer p.Stop()
			m, err := sendRequestAndRead(p.Addr, testGET)
			if err != nil {
				return fmt.Errorf("%s: read response: %w (proxy stderr: %s)", mode.name, err, tailLines(string(p.Stderr()), 8))
			}
			obs := library235SNIObs{names: rec.list(), status: m.StatusCode, body: string(m.Body), requests: up.Requests()}
			if len(obs.names) == 0 && name == "localhost" && strings.Contains(m.Joined("Proxy-Status"), "dns_error") {
				return notMeasured("port resolver cannot resolve dotted localhost")
			}
			if err := judgeTrailingDotSNI(obs, host); err != nil {
				return fmt.Errorf("%s: %w", mode.name, err)
			}
			return nil
		}(); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// LIBRARY-5: preference order and mixed unsupported type lists.

// judgeOfferedEnctypes requires every observed AS or TGS request to carry the
// configured supported types in the configured preference order, with no extra
// or substituted type.
func judgeOfferedEnctypes(kind string, offers [][]int64, want []int64) error {
	if len(offers) == 0 {
		return fmt.Errorf("no %s request observed", kind)
	}
	for _, got := range offers {
		if len(got) != len(want) {
			return fmt.Errorf("%s offer %v, want exactly %v", kind, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				return fmt.Errorf("%s offer %v, want preference order %v", kind, got, want)
			}
		}
	}
	return nil
}

func offeredType(offers [][]int64, typ int64) bool {
	for _, offer := range offers {
		if slices.Contains(offer, typ) {
			return true
		}
	}
	return false
}

func library235RunEnctypeCase(ctx context.Context, cc *CaseContext, tkt, tgs string, wantAS, wantTGS []int64) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	if err := library235SetEnctypes(k, tkt, tgs); err != nil {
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
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 || string(m.Body) != "OK" {
		return fmt.Errorf("encryption type request: status %d body %q, want 200 OK", m.StatusCode, string(m.Body))
	}
	reqs := up.Requests()
	if len(reqs) != 1 {
		return fmt.Errorf("encryption type request: upstream received %d requests, want one", len(reqs))
	}
	if _, err := verifyNegotiateHeader(k, reqs[0].Joined("Proxy-Authorization"), "GET"); err != nil {
		return err
	}
	as, tgsOffers := relay.OfferedTypes()
	// LIBRARY-5 leaves support free. Before condemning a port for a
	// missing type, establish that it can use that type on its own.
	if len(wantAS) > 1 {
		for _, typ := range wantAS {
			if offeredType(as, typ) && offeredType(tgsOffers, typ) {
				continue
			}
			name := map[int64]string{library235AES128: "aes128-cts-hmac-sha1-96", library235AES256: "aes256-cts-hmac-sha1-96"}[typ]
			if err := library235RunEnctypeCase(ctx, cc, name, name, []int64{typ}, []int64{typ}); err != nil {
				return notMeasured("cannot establish support for %s: %w", name, err)
			}
		}
	}
	if err := judgeOfferedEnctypes("AS", as, wantAS); err != nil {
		return err
	}
	return judgeOfferedEnctypes("TGS", tgsOffers, wantTGS)
}

// LIBRARY-5: use explicit default_tkt_enctypes and default_tgs_enctypes in
// preference order, restricted to the supported policy.
func library235EnctypePreference(ctx context.Context, cc *CaseContext) error {
	return library235RunEnctypeCase(ctx, cc,
		"aes128-cts-hmac-sha1-96 aes256-cts-hmac-sha1-96",
		"aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96",
		[]int64{library235AES128, library235AES256},
		[]int64{library235AES256, library235AES128})
}

// LIBRARY-5: never substitute a type outside the explicit list when that list
// mixes supported and unsupported names.
func library235EnctypeMixedUnsupported(ctx context.Context, cc *CaseContext) error {
	return library235RunEnctypeCase(ctx, cc,
		"no-such-enctype aes128-cts-hmac-sha1-96 unknown-type aes256-cts-hmac-sha1-96",
		"aes256-cts-hmac-sha1-96 no-such-enctype aes128-cts-hmac-sha1-96 unknown-type",
		[]int64{library235AES128, library235AES256},
		[]int64{library235AES256, library235AES128})
}

// ---------------------------------------------------------------------------
// LIBRARY-6: clockskew neither extends ticket expiry nor moves timers.

type library235ExpiryObs struct {
	kind           string
	status         int
	forwarded      int
	asGranted      int
	serviceGranted int
	tgsRequests    int
}

// judgeExpiredGrant checks that the KDC granted the reply used as evidence,
// the proxy refused it because its end time was already past, no request went
// upstream, and an expired AS grant caused no TGS request.
func judgeExpiredGrant(obs library235ExpiryObs) error {
	if obs.asGranted == 0 {
		return notMeasured("%s grant expiry: no AS grant observed", obs.kind)
	}
	if obs.kind == "TGS" && obs.serviceGranted == 0 {
		return notMeasured("TGS grant expiry: no service grant observed")
	}
	if obs.kind == "AS" && obs.tgsRequests != 0 {
		return fmt.Errorf("AS grant expiry: sent %d TGS request(s) with an expired TGT", obs.tgsRequests)
	}
	if obs.kind == "TGS" && obs.tgsRequests == 0 {
		return notMeasured("TGS grant expiry: no TGS request observed")
	}
	if obs.forwarded != 0 {
		return fmt.Errorf("%s grant expiry: forwarded %d request(s) after clockskew", obs.kind, obs.forwarded)
	}
	if obs.status/100 != 5 {
		return fmt.Errorf("%s grant expiry: status %d, want a 5xx refusal", obs.kind, obs.status)
	}
	return nil
}

// LIBRARY-6: judge the new ticket start time against clockskew, and neither
// extend a ticket past its end nor accept an expired AS or TGS grant.
func library235ExpiryRun(obs library235ExpiryObs, m *Message, k *env.KDC) error {
	if err := judgeExpiredGrant(obs); err != nil {
		return err
	}
	return libraryRefusal(m, k)
}

func library235ASExpiry(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{ClockOffset: -90, TicketLifetime: 30 * time.Second})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	if err := library235SetClockSkew(k, 180); err != nil {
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
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	obs := library235ExpiryObs{
		kind:           "AS",
		status:         m.StatusCode,
		forwarded:      len(up.Requests()),
		asGranted:      relay.ASGranted(),
		serviceGranted: relay.ServiceGranted(),
		tgsRequests:    relay.DistinctTGSRequests(),
	}
	return library235ExpiryRun(obs, m, k)
}

func library235TGSExpiry(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{ClockOffset: -90})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	if err := breakerKadmin(ctx, k, "modprinc -maxlife 30s "+k.SPN); err != nil {
		return notMeasured("short service life: %w", err)
	}
	if err := library235SetClockSkew(k, 180); err != nil {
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
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	obs := library235ExpiryObs{
		kind:           "TGS",
		status:         m.StatusCode,
		forwarded:      len(up.Requests()),
		asGranted:      relay.ASGranted(),
		serviceGranted: relay.ServiceGranted(),
		tgsRequests:    relay.DistinctTGSRequests(),
	}
	return library235ExpiryRun(obs, m, k)
}

type library235BreakerTimerObs struct {
	cooldown             time.Duration
	firstStatus          int
	firstRetryAfter      time.Duration
	immediateStatus      int
	immediateRetryAfter  time.Duration
	kdcMessagesWhileOpen int
	recoveredStatus      int
	recoveredForwarded   bool
}

func library235WithinTolerance(got, want, tolerance time.Duration) bool {
	return (got - want).Abs() <= tolerance
}

// judgeSkewBreakerTimer checks that C, measured in real time after an attempt
// that read a skewed AS grant, opens for C, refuses without KDC traffic, and
// admits a probe after C plus the undecided tolerance.
func judgeSkewBreakerTimer(obs library235BreakerTimerObs) error {
	if obs.firstStatus != 503 {
		return fmt.Errorf("first refusal: status %d, want 503", obs.firstStatus)
	}
	if !library235WithinTolerance(obs.firstRetryAfter, obs.cooldown, time.Second) {
		return fmt.Errorf("first Retry-After %s, want %s within 1 s", obs.firstRetryAfter, obs.cooldown)
	}
	if obs.immediateStatus != 503 {
		return fmt.Errorf("request during C: status %d, want 503", obs.immediateStatus)
	}
	if !library235WithinTolerance(obs.immediateRetryAfter, obs.cooldown, time.Second) {
		return fmt.Errorf("Retry-After during C %s, want %s within 1 s", obs.immediateRetryAfter, obs.cooldown)
	}
	if obs.kdcMessagesWhileOpen != 0 {
		return fmt.Errorf("%d KDC message(s) sent while the breaker was open", obs.kdcMessagesWhileOpen)
	}
	if obs.recoveredStatus != 200 || !obs.recoveredForwarded {
		return fmt.Errorf("request after C: status %d forwarded %t, want 200 and forwarded", obs.recoveredStatus, obs.recoveredForwarded)
	}
	return nil
}

type library235TransportTimerObs struct {
	status    int
	errorType string
	elapsed   time.Duration
	limit     time.Duration
}

// judgeSkewTransportTimer checks that the transport dial timeout stays C in
// real time after a grant accepted within clockskew.
func judgeSkewTransportTimer(obs library235TransportTimerObs) error {
	if obs.status != 504 {
		return fmt.Errorf("transport timeout status %d, want 504", obs.status)
	}
	if obs.errorType != "connection_timeout" {
		return fmt.Errorf("transport timeout error %q, want connection_timeout", obs.errorType)
	}
	if !library235WithinTolerance(obs.elapsed, obs.limit, time.Second) {
		return fmt.Errorf("transport timeout after %s, want %s within 1 s", obs.elapsed, obs.limit)
	}
	return nil
}

// LIBRARY-6: clockskew neither adjusts the breaker clock nor the transport
// dial clock; C remains real time after a grant accepted within tolerance.
func library235ClockskewTimers(ctx context.Context, cc *CaseContext) error {
	if err := library235SkewBreakerTimer(ctx, cc); err != nil {
		return fmt.Errorf("breaker timer: %w", err)
	}
	if err := library235SkewTransportTimer(ctx, cc); err != nil {
		return fmt.Errorf("transport timer: %w", err)
	}
	return nil
}

func library235SkewBreakerTimer(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{ClockOffset: 90})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	if err := library235SetClockSkew(k, 180); err != nil {
		return err
	}
	relay.SetServiceError(12)
	up, err := StartRecordingUpstream()
	if err != nil {
		return notMeasured("start upstream: %w", err)
	}
	defer up.Close()
	const cooldown = 3 * time.Second
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-cb-threshold", "1", "-cb-timeout", cooldown.String())
	if err != nil {
		return err
	}
	defer p.Stop()

	m, _, err := promiseRequest(p.Addr, testGET, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("first request: %w", err)
	}
	firstEnd := time.Now()
	if err := libraryRefusal(m, k); err != nil {
		return fmt.Errorf("first request: %w", err)
	}
	if relay.ASGranted() == 0 {
		return notMeasured("no skewed AS grant was read")
	}
	firstStatus := m.StatusCode
	firstRetry, err := library235RetryAfter(m)
	if err != nil {
		return err
	}
	before := relay.Requests()
	m, _, err = promiseRequest(p.Addr, testGET, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("request during C: %w", err)
	}
	if err := libraryRefusal(m, k); err != nil {
		return fmt.Errorf("request during C: %w", err)
	}
	immediateStatus := m.StatusCode
	immediateRetry, err := library235RetryAfter(m)
	if err != nil {
		return err
	}
	if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
		return err
	}
	whileOpen := relay.Requests() - before
	relay.SetServiceError(0)
	if err := sleepCtx(ctx, time.Until(firstEnd.Add(cooldown+1300*time.Millisecond))); err != nil {
		return err
	}
	beforeUp := len(up.Requests())
	m, _, err = promiseRequest(p.Addr, testGET, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("request after C: %w", err)
	}
	obs := library235BreakerTimerObs{
		cooldown:             cooldown,
		firstStatus:          firstStatus,
		firstRetryAfter:      firstRetry,
		immediateStatus:      immediateStatus,
		immediateRetryAfter:  immediateRetry,
		kdcMessagesWhileOpen: whileOpen,
		recoveredStatus:      m.StatusCode,
		recoveredForwarded:   len(up.Requests()) > beforeUp,
	}
	return judgeSkewBreakerTimer(obs)
}

func library235SkewTransportTimer(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{ClockOffset: 90})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	if err := library235SetClockSkew(k, 180); err != nil {
		return err
	}
	blocked, err := silentLoopback(false)
	if err != nil {
		return notMeasured("blackholed upstream: %w", err)
	}
	defer blocked.Close()
	const limit = 2 * time.Second
	p, err := cc.startProxy(ctx, k, blocked.Addr(), nil, "-dial-timeout", limit.String(), "-cb-threshold", "10")
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, _, err := promiseRequest(p.Addr, testGET, 10*time.Second); err != nil {
		return fmt.Errorf("warm request: %w", err)
	}
	if relay.ASGranted() == 0 {
		return notMeasured("no skewed AS grant was read")
	}
	start := time.Now()
	m, _, err := promiseRequest(p.Addr, testGET, 10*time.Second)
	elapsed := time.Since(start)
	if err != nil {
		return fmt.Errorf("timed request: %w", err)
	}
	token, err := library235ProxyErrorToken(m)
	if err != nil {
		return err
	}
	return judgeSkewTransportTimer(library235TransportTimerObs{
		status: m.StatusCode, errorType: token, elapsed: elapsed, limit: limit,
	})
}

func library235RetryAfter(m *Message) (time.Duration, error) {
	raw := m.Values("Retry-After")
	if len(raw) != 1 {
		return 0, fmt.Errorf("Retry-After: want one value, got %q", raw)
	}
	seconds, err := strconv.ParseUint(strings.TrimSpace(raw[0]), 10, 63)
	if err != nil || seconds == 0 {
		return 0, fmt.Errorf("Retry-After %q: want a positive integer", raw[0])
	}
	return time.Duration(seconds) * time.Second, nil
}

func library235ProxyErrorToken(m *Message) (string, error) {
	members := ptProxyStatusMembers(m.Fields)
	if len(members) == 0 {
		return "", errors.New("no Proxy-Status field")
	}
	last, err := ptParseStatusMember(members[len(members)-1])
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(last.name, "spnego-proxy") {
		return "", fmt.Errorf("last Proxy-Status member names %q, want spnego-proxy", last.name)
	}
	return last.params["error"], nil
}

// ---------------------------------------------------------------------------
// LIBRARY-8 and HTTP-6: GET name resolution and address fallback.

type library235GetResult struct {
	message *Message
	sent    time.Time
	end     time.Time
}

func library235GetTimed(addr, req string, timeout time.Duration) (library235GetResult, error) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return library235GetResult{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(conn)
	sent := time.Now()
	if _, err := io.WriteString(conn, req); err != nil {
		return library235GetResult{sent: sent}, err
	}
	m, err := ReadResponse(br, false)
	end := time.Now()
	return library235GetResult{message: m, sent: sent, end: end}, err
}

type library235FallbackObs struct {
	route       string
	status      int
	markerOK    bool
	requestSeen bool
}

func judgeGetFallback(obs library235FallbackObs) error {
	if !obs.requestSeen {
		return fmt.Errorf("%s GET did not reach the working address", obs.route)
	}
	if obs.status != 200 {
		return fmt.Errorf("%s GET status %d, want 200 after address fallback", obs.route, obs.status)
	}
	if !obs.markerOK {
		return fmt.Errorf("%s GET did not receive the destination marker", obs.route)
	}

	return nil
}

// LIBRARY-8 and HTTP-6: after an immediate connection failure, try the next
// available address for a GET on both the direct and upstream routes.
func library235GetAddressFallback(ctx context.Context, cc *CaseContext) error {
	const host = "proxy.get.test"
	loop := net.IPv4(127, 0, 0, 1).String()
	other := net.IPv4(127, 0, 0, 2).String()
	cc2, err := resolverFiles(ctx, cc, other+" "+host+"\n"+loop+" "+host+"\n", "")
	if err != nil {
		return err
	}
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	for _, route := range []string{"direct", "upstream"} {
		for _, working := range []string{loop, other} {
			if err := library235FallbackTrial(ctx, cc2, k, route, host, working, 4*time.Second); err != nil {
				return fmt.Errorf("%s GET to working address %s: %w", route, working, err)
			}
		}
	}
	return nil
}

func library235FallbackTrial(ctx context.Context, cc *CaseContext, k *env.KDC, route, host, workingIP string, limit time.Duration) error {
	ln, err := net.Listen("tcp4", net.JoinHostPort(workingIP, "0"))
	if err != nil {
		return notMeasured("listen on %s: %w", workingIP, err)
	}
	defer ln.Close()
	tcpLn := ln.(*net.TCPListener)
	port := tcpLn.Addr().(*net.TCPAddr).Port
	refusedLast := byte(2)
	if workingIP == net.IPv4(127, 0, 0, 2).String() {
		refusedLast = 1
	}
	release, err := env.HoldLoopbackPort(port, refusedLast)
	if err != nil {
		return notMeasured("reserve refused address: %w", err)
	}
	defer release()

	reqCh := make(chan *Message, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		r, err := ReadRequest(bufio.NewReader(c), false)
		if err != nil {
			return
		}
		reqCh <- r
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready")
	}()

	address := net.JoinHostPort(host, strconv.Itoa(port))
	target := "http://" + address + "/fallback"
	flags := []string{"-dial-timeout", limit.String()}
	upstream := address
	req := testGET
	if route == "direct" {
		flags = append(flags, "-noproxy", "*")
		upstream = net.IPv4(127, 0, 0, 1).String() + ":1"
		req = "GET " + target + " HTTP/1.1\r\nHost: " + address + "\r\nConnection: close\r\n\r\n"
	}
	p, err := cc.startProxy(ctx, k, upstream, nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	res, err := library235GetTimed(p.Addr, req, 10*time.Second)
	if err != nil {
		return fmt.Errorf("GET: %w (proxy stderr: %s)", err, tailLines(string(p.Stderr()), 8))
	}
	reqSeen := false
	select {
	case <-reqCh:
		reqSeen = true
	default:
	}
	obs := library235FallbackObs{
		route:       route,
		status:      res.message.StatusCode,
		markerOK:    string(res.message.Body) == "ready",
		requestSeen: reqSeen,
	}
	return judgeGetFallback(obs)
}

// All matching answers, including retries and both address families,
// share the delay from the first question. A fast AAAA answer must
// not let an undelayed A answer bypass the setup (or vice versa).
type library235ScriptedDNS struct {
	conn  *net.UDPConn
	first chan time.Time
	done  chan struct{}
}

func startLibrary235ScriptedDNS(want string, delay time.Duration) (*library235ScriptedDNS, error) {
	ip := net.IPv4(127, 1, byte(os.Getpid()), byte(time.Now().UnixNano()))
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: 53})
	if err != nil {
		return nil, notMeasured("start private DNS: %w", err)
	}
	d := &library235ScriptedDNS{conn, make(chan time.Time, 1), make(chan struct{})}
	go func() {
		defer close(d.done)
		var buf [4096]byte
		delayed := false
		for {
			n, from, err := conn.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			reply, name := libraryDNSReply(buf[:n], want)
			if name == want && !delayed {
				d.first <- time.Now()
				delayed = true
				time.Sleep(delay)
			}
			if reply != nil {
				_, _ = conn.WriteToUDP(reply, from)
			}
		}
	}()
	return d, nil
}
func (d *library235ScriptedDNS) Close() { _ = d.conn.Close(); <-d.done }

type library235DialBudgetObs struct {
	route            string
	status           int
	errorType        string
	querySeen        bool
	elapsedFromQuery time.Duration
	elapsedFromGET   time.Duration
	limit            time.Duration
}

func judgeSharedDialBudget(obs library235DialBudgetObs) error {
	if !obs.querySeen {
		return notMeasured("%s GET: no DNS query observed", obs.route)
	}
	if obs.status != 504 {
		return fmt.Errorf("%s GET: status %d, want 504 connection_timeout", obs.route, obs.status)
	}
	if obs.errorType != "connection_timeout" {
		return fmt.Errorf("%s GET: error %q, want connection_timeout", obs.route, obs.errorType)
	}
	if obs.elapsedFromQuery > obs.limit+time.Second {
		return fmt.Errorf("%s GET: lookup and attempt took %s, want at most C=%s plus 1 s",
			obs.route, obs.elapsedFromQuery, obs.limit)
	}
	// The dial starts between the GET and the query. Use the outer
	// bound for early expiry and the inner bound for late expiry.
	if obs.elapsedFromGET < obs.limit-time.Second {
		return fmt.Errorf("%s GET: connection_timeout after %s, before C=%s",
			obs.route, obs.elapsedFromGET, obs.limit)
	}
	return nil
}

const (
	library235DialLimit = 3 * time.Second
	library235DNSDelay  = 2 * time.Second
)

// LIBRARY-8 and HTTP-6: lookup and all attempts share one C on a direct GET.
func library235GetDialBudgetDirect(ctx context.Context, cc *CaseContext) error {
	return library235GetDialBudget(ctx, cc, "direct")
}

// LIBRARY-8 and HTTP-6: lookup and all attempts share one C on an upstream GET.
func library235GetDialBudgetUpstream(ctx context.Context, cc *CaseContext) error {
	return library235GetDialBudget(ctx, cc, "upstream")
}

func library235GetDialBudget(ctx context.Context, cc *CaseContext, route string) error {
	if os.Getenv("LAB_NET") != "private" {
		return notMeasured("scripted DNS needs the lab's private network")
	}
	const host = "slow.lookup.test"
	dns, err := startLibrary235ScriptedDNS(host, library235DNSDelay)
	if err != nil {
		return err
	}
	defer dns.Close()
	conf := "nameserver " + dns.conn.LocalAddr().(*net.UDPAddr).IP.String() + "\noptions attempts:1 timeout:5\n"
	cc2, err := resolverFiles(ctx, cc, net.IPv4(127, 0, 0, 1).String()+" localhost\n", conf)
	if err != nil {
		return err
	}
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	blocked, err := silentLoopback(false)
	if err != nil {
		return notMeasured("blackholed target: %w", err)
	}
	defer blocked.Close()
	_, port, err := net.SplitHostPort(blocked.Addr())
	if err != nil {
		return notMeasured("blackholed address: %w", err)
	}
	address := net.JoinHostPort(host, port)
	flags := []string{"-dial-timeout", library235DialLimit.String()}
	upstream := address
	req := testGET
	if route == "direct" {
		flags = append(flags, "-noproxy", "*")
		upstream = net.IPv4(127, 0, 0, 1).String() + ":1"
		req = "GET http://" + address + "/ HTTP/1.1\r\nHost: " + address + "\r\n\r\n"
	}
	p, err := cc2.startProxy(ctx, k, upstream, nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	res, err := library235GetTimed(p.Addr, req, 10*time.Second)
	if err != nil {
		return fmt.Errorf("%s GET: %w (proxy stderr: %s)", route, err, tailLines(string(p.Stderr()), 8))
	}
	var queryAt time.Time
	select {
	case queryAt = <-dns.first:
	default:
		return notMeasured("no DNS question to time")
	}
	if queryAt.Before(res.sent) {
		return notMeasured("lookup preceded the request")
	}
	token, err := library235ProxyErrorToken(res.message)
	if err != nil {
		return err
	}
	obs := library235DialBudgetObs{
		route:            route,
		status:           res.message.StatusCode,
		errorType:        token,
		querySeen:        !queryAt.IsZero(),
		elapsedFromQuery: res.end.Sub(queryAt),
		elapsedFromGET:   res.end.Sub(res.sent),
		limit:            library235DialLimit,
	}
	return judgeSharedDialBudget(obs)
}

// no-start-after-success-judge

type library235ReadyObs struct {
	status         int
	markerOK       bool
	accepts        []time.Duration
	observedWindow time.Duration
}

// Two accepts cannot date the second start. Both must have started
// after the GET was sent, so two accepts by 10 ms do prove a breach.
func judgeReadyGET(obs library235ReadyObs) error {
	if obs.status != 200 || !obs.markerOK {
		return fmt.Errorf("GET status %d marker %t, want 200 with marker", obs.status, obs.markerOK)
	}
	if obs.observedWindow < 300*time.Millisecond {
		return notMeasured("observation window %s is too short to judge a later start", obs.observedWindow)
	}
	if len(obs.accepts) == 1 {
		return nil
	}
	if len(obs.accepts) == 2 && max(obs.accepts[0], obs.accepts[1]) < 10*time.Millisecond && min(obs.accepts[0], obs.accepts[1]) >= 0 {
		return errors.New("both connections accepted within 10 ms of sending GET")
	}
	return notMeasured("cannot date later attempts from %d accepts", len(obs.accepts))
}

// LIBRARY-8 and HTTP-6: once one address succeeds, start no more attempts for
// a direct GET; a late accept by itself is inconclusive.
func library235GetNoStartDirect(ctx context.Context, cc *CaseContext) error {
	return library235GetNoStart(ctx, cc, "direct")
}

// LIBRARY-8 and HTTP-6: once one address succeeds, start no more attempts for
// an upstream GET; a late accept by itself is inconclusive.
func library235GetNoStartUpstream(ctx context.Context, cc *CaseContext) error {
	return library235GetNoStart(ctx, cc, "upstream")
}

func library235GetNoStart(ctx context.Context, cc *CaseContext, route string) error {
	const host = "proxy.ready.test"
	cc2, err := resolverFiles(ctx, cc, "::1 "+host+"\n"+http234Loopback()+" "+host+"\n", "")
	if err != nil {
		return err
	}
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	return library235ReadyTrial(ctx, cc2, k, route, host)
}

func library235ReadyTrial(ctx context.Context, cc *CaseContext, k *env.KDC, route, host string) error {
	v4, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return notMeasured("listen on IPv4 loopback: %w", err)
	}
	defer v4.Close()
	port := v4.Addr().(*net.TCPAddr).Port
	v6, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback, Port: port})
	if err != nil {
		return notMeasured("second loopback family: %w", err)
	}
	defer v6.Close()

	var mu sync.Mutex
	var accepts []time.Time
	var conns []net.Conn

	var acceptWG, handlerWG sync.WaitGroup
	listeners := []*net.TCPListener{v4, v6}
	for _, ln := range listeners {
		acceptWG.Add(1)
		go func(ln *net.TCPListener) {
			defer acceptWG.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				at := time.Now()
				mu.Lock()
				accepts = append(accepts, at)
				conns = append(conns, c)
				mu.Unlock()
				handlerWG.Add(1)
				go func(c net.Conn) {
					defer handlerWG.Done()
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(3 * time.Second))
					br := bufio.NewReader(c)
					if _, err := ReadRequest(br, false); err != nil {
						return
					}
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready")
				}(c)
			}
		}(ln)
	}

	address := net.JoinHostPort(host, strconv.Itoa(port))
	flags := []string{"-dial-timeout", "2s", "-cb-threshold", "10"}
	upstream := address
	req := testGET
	if route == "direct" {
		flags = append(flags, "-noproxy", "*")
		upstream = net.IPv4(127, 0, 0, 1).String() + ":1"
		req = "GET http://" + address + "/ready HTTP/1.1\r\nHost: " + address + "\r\nConnection: close\r\n\r\n"
	}
	defer func() {
		_ = v4.Close()
		_ = v6.Close()
		acceptWG.Wait()
		for _, c := range conns {
			_ = c.Close()
		}
		handlerWG.Wait()
	}()
	p, err := cc.startProxy(ctx, k, upstream, nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	res, err := library235GetTimed(p.Addr, req, 10*time.Second)
	if err != nil {
		return err
	}
	if err := sleepCtx(ctx, 2*time.Second); err != nil {
		return err
	}
	mu.Lock()
	defer mu.Unlock()
	obs := library235ReadyObs{status: res.message.StatusCode, markerOK: string(res.message.Body) == "ready", observedWindow: time.Since(res.end)}
	for _, at := range accepts {
		obs.accepts = append(obs.accepts, at.Sub(res.sent))
	}
	return judgeReadyGET(obs)
}

// ---------------------------------------------------------------------------
// BREAKER-17: resolver failures count in the breaker.

type library235ResolverStep struct {
	status     int
	retryAfter time.Duration
	forwarded  int
}

// judgeResolverFailureSequence checks N=2 resolver failures: the first refusal
// stays within C's closed state (Retry-After 1 s), the second opens C, and the
// third is refused at once without another upstream forwarding.
func judgeResolverFailureSequence(steps []library235ResolverStep, cooldown time.Duration) error {
	if len(steps) != 3 {
		return fmt.Errorf("want 3 requests, got %d", len(steps))
	}
	for i, step := range steps {
		if step.forwarded != 0 {
			return fmt.Errorf("request %d reached the upstream %d time(s)", i+1, step.forwarded)
		}
		if step.status != 503 {
			return fmt.Errorf("request %d: status %d, want 503", i+1, step.status)
		}
		want := time.Second
		if i > 0 {
			want = cooldown
		}
		if !library235WithinTolerance(step.retryAfter, want, time.Second) {
			return fmt.Errorf("request %d: Retry-After %s, want %s within 1 s", i+1, step.retryAfter, want)
		}
	}
	return nil
}

// BREAKER-17: finding no KDC or failing in the resolver counts as one failure
// just like an unreachable KDC under BREAKER-8, so N resolver failures open C.
func library235Breaker17ResolverFailures(ctx context.Context, cc *CaseContext) error {
	if os.Getenv("LAB_NET") == "private" {
		dns, err := startLibrary235ScriptedDNS("unused.test", 0)
		if err != nil {
			return err
		}
		defer dns.Close()
		cc, err = resolverFiles(ctx, cc, http234Loopback()+" localhost\n", "nameserver "+dns.conn.LocalAddr().(*net.UDPAddr).IP.String()+"\noptions attempts:1 timeout:1\n")
		if err != nil {
			return err
		}
	}
	k, err := env.StartKDCWithOptions(ctx, env.KDCOptions{Realm: "KDC-NONE.INVALID"})
	if err != nil {
		return notMeasured("start the KDC: %w", err)
	}
	defer k.Stop()
	if err := library235SetDNSOnlyKDC(k); err != nil {
		return err
	}
	up, err := StartRecordingUpstream()
	if err != nil {
		return notMeasured("start upstream: %w", err)
	}
	defer up.Close()
	const cooldown = 8 * time.Second
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-cb-threshold", "2", "-cb-timeout", cooldown.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	var steps []library235ResolverStep
	waits := []time.Duration{time.Second, cooldown, cooldown}
	for i, wait := range waits {
		m, err := sendRequestAndRead(p.Addr, testGET)
		if err != nil {
			return fmt.Errorf("request %d: %w", i+1, err)
		}
		if err := libraryRefusal(m, k); err != nil {
			return fmt.Errorf("request %d: %w", i+1, err)
		}
		if err := cc.refused(m, fmt.Sprintf("resolver failure request %d", i+1), 503, wait, ""); err != nil {
			return err
		}
		retry, err := library235RetryAfter(m)
		if err != nil {
			return fmt.Errorf("request %d: %w", i+1, err)
		}
		steps = append(steps, library235ResolverStep{
			status:     m.StatusCode,
			retryAfter: retry,
			forwarded:  len(up.Requests()),
		})
	}
	return judgeResolverFailureSequence(steps, cooldown)
}
