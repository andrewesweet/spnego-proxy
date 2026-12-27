package contract

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func init() {
	for _, c := range []struct{ id, rule, why string }{
		{"failover", "53", "abandons a list after a refused connection or starts another attempt"},
		{"failover-budget", "53", "counts the proof budget separately for each listed KDC after a lost answer"},
		{"types", "54", "offers extra encryption types in AS or TGS requests"},
		{"empty-tkt", "54", "silently replaces an unsupported default_tkt_enctypes list"},
		{"empty-tgs", "54", "ignores an empty service type list or repeats a successful proof"},
		{"empty-tkt-open", "54", "hides an empty login list when the breaker opens"},
		{"empty-tgs-open", "54", "hides an empty service list when the breaker opens"},
		{"skew", "55", "uses a fixed tolerance for KDC reply times"},
		{"skew-behind", "55", "checks only future start times"},
		{"skew-tgs", "55", "accepts a future service grant after an on-time login"},
		{"skew-tgs-behind", "55", "accepts an old service grant after an on-time login"},
		{"suffix", "56", "ignores a domain suffix for the service principal"},
		{"exact", "56", "lets a domain suffix override an exact host mapping"},
	} {
		registerCoded(CodedCase{ID: "library-kdc-" + c.id, Catalogue: "FEAT-RULE-" + c.rule, Parallel: true, Catches: c.why, Run: func(ctx context.Context, cc *CaseContext) error {
			return libraryKerberos(ctx, cc, c.id)
		}})
	}
}

func libraryKerberos(ctx context.Context, cc *CaseContext, kind string) error {
	var opts env.KDCOptions
	offset := 90
	if strings.HasSuffix(kind, "-behind") {
		offset = -90
	}
	if kind == "skew" || kind == "skew-behind" {
		opts.ClockOffset = offset
	}
	if kind == "failover-budget" {
		return libraryBudget(ctx, cc)
	}
	k, watch, err := startWatchedKDC(ctx, opts)
	if err != nil {
		return err
	}
	defer k.Stop()
	defer watch.Close()
	data, err := os.ReadFile(k.Krb5Conf)
	if err != nil {
		return notMeasured("read fixture: %w", err)
	}
	conf := string(data)
	service := k
	// Keep both KDC profiles unchanged. Only the proxy sees the mapping.
	run := func(config string, refuse bool) error {
		k.Krb5Conf = filepath.Join(k.Dir, "client.conf")
		if err := os.WriteFile(k.Krb5Conf, []byte(config), 0600); err != nil {
			return notMeasured("write fixture: %w", err)
		}
		return libraryLogin(ctx, cc, k, service, watch, kind, refuse)
	}
	granted := watch.ASGranted
	tgsSkew := strings.HasPrefix(kind, "skew-tgs")
	if kind == "suffix" || kind == "exact" || tgsSkew {
		// A second realm can shift the service grant alone. The login
		// and cross-realm tickets both come from the unshifted KDC.
		remote := env.KDCOptions{Realm: "SERVICE.TEST", Service: "HTTP/proxy.svc.test"}
		if tgsSkew {
			remote.ClockOffset = offset
		}
		s, w, err := startWatchedKDC(ctx, remote)
		if err != nil {
			return err
		}
		defer s.Stop()
		defer w.Close()
		service = s
		k.SPN = s.SPN
		for _, db := range []*env.KDC{k, s} {
			if err := breakerKadmin(ctx, db, "addprinc -pw disposable-fixture krbtgt/"+s.Realm+"@"+k.Realm); err != nil {
				return notMeasured("test trust: %w", err)
			}
		}
		other := fmt.Sprintf(" %s = {\n  kdc = %s:%d\n }\n", s.Realm, net.IPv4(127, 0, 0, 1), w.Port())
		conf = strings.Replace(conf, "[domain_realm]", other+"\n[domain_realm]", 1)
		if kind == "exact" {
			conf += " .svc.test = " + k.Realm + "\n proxy.svc.test = " + s.Realm + "\n"
		} else {
			conf += " .test = " + k.Realm + "\n .svc.test = " + s.Realm + "\n"
		}
		if !tgsSkew {
			if err := run(conf, false); err != nil {
				return err
			}
			if w.DistinctTGSRequests() == 0 {
				return errors.New("no service request in the mapped realm")
			}
			return nil
		}
		granted = w.ServiceGranted
	}
	switch kind {
	case "failover":
		port, err := env.FreePort()
		if err != nil {
			return notMeasured("choose refused port: %w", err)
		}
		release, err := env.HoldPort(port)
		if err != nil {
			return notMeasured("reserve refused port: %w", err)
		}
		defer release()
		live := fmt.Sprintf("kdc = %s:%d", net.IPv4(127, 0, 0, 1), watch.Port())
		dead := fmt.Sprintf("kdc = %s:%d", net.IPv4(127, 0, 0, 1), port)
		for _, pair := range []string{dead + "\n " + live, live + "\n " + dead} {
			if err := run(strings.Replace(conf, live, pair, 1), false); err != nil {
				return err
			}
		}
		return nil
	case "skew", "skew-behind", "skew-tgs", "skew-tgs-behind":
		skew := func(seconds string) string {
			return strings.Replace(conf, "[libdefaults]", "[libdefaults]\n clockskew = "+seconds, 1)
		}
		if err := run(skew("180"), false); err != nil {
			return fmt.Errorf("inside tolerance: %w", err)
		}
		before := granted()
		if err := run(skew("5"), true); err != nil {
			return fmt.Errorf("outside tolerance: %w", err)
		}
		if granted() == before {
			return errors.New("no successful shifted reply to check outside the tolerance")
		}
		return nil
	default:
		// The policy alone allows AES128 too. Only the request lists exclude it.
		const aes = "aes256-cts-hmac-sha1-96"
		conf = strings.Replace(conf, "permitted_enctypes = "+aes, "permitted_enctypes = "+aes+" aes128-cts-hmac-sha1-96", 1)
		list, empty := strings.CutPrefix(strings.TrimSuffix(kind, "-open"), "empty-")
		if empty {
			conf = strings.Replace(conf, "default_"+list+"_enctypes = "+aes, "default_"+list+"_enctypes = no-such-enctype", 1)
		}
		err := run(conf, empty)
		if empty {
			proofs := watch.ProofRequests()
			if list == "tkt" && watch.DistinctASRequests() != 0 {
				return errors.Join(err, errors.New("sent an AS request with no supported login type"))
			}
			if list == "tgs" && (proofs > 1 || proofs == 1 && watch.ASGranted() == 0) {
				return errors.Join(err, fmt.Errorf("empty service list: %d proofs, %d AS grants, at most one successful proof allowed", proofs, watch.ASGranted()))
			}
		}
		as, tgs := watch.OfferedTypes()
		for label, offers := range map[string][][]int64{"tkt": as, "tgs": tgs} {
			if !empty && len(offers) == 0 && err == nil {
				return fmt.Errorf("missing %s request", label)
			}
			for _, types := range offers {
				if label == list && len(types) > 0 || label != list && len(types) == 0 {
					return fmt.Errorf("unexpected %s request with types %v", label, types)
				}
				for _, typ := range types {
					if typ != 18 {
						return fmt.Errorf("offered %s type %d outside the configured list", label, typ)
					}
				}
			}
		}
		return err
	}
}

// Both listed endpoints take the request and lose the answer. Whichever
// the proxy picks first, the single sending exhausts M. A second client
// tests that this also holds across attempts with the breaker still closed.
func libraryBudget(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var relays []*env.KDCProxy
	for range 2 {
		p, err := k.Script(env.KDCProxyOptions{ResetProofAnswers: true})
		if err != nil {
			return notMeasured("start proof relay: %w", err)
		}
		defer p.Close()
		relays = append(relays, p)
	}
	data, err := os.ReadFile(k.Krb5Conf)
	if err != nil {
		return notMeasured("read KDC profile: %w", err)
	}
	line := func(i int) string { return fmt.Sprintf("kdc = %s:%d", net.IPv4(127, 0, 0, 1), relays[i].Port()) }
	conf := strings.Replace(string(data), line(1), line(0)+"\n "+line(1), 1)
	if !strings.Contains(conf, line(0)+"\n "+line(1)) {
		return notMeasured("missing relay pair in the test profile")
	}
	k.Krb5Conf = filepath.Join(k.Dir, "client.conf")
	if err := os.WriteFile(k.Krb5Conf, []byte(conf), 0600); err != nil {
		return notMeasured("write two KDCs: %w", err)
	}
	up, err := StartRecordingUpstream()
	if err != nil {
		return notMeasured("start upstream: %w", err)
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-tries", "1", "-cb-threshold", "10")
	if err != nil {
		return err
	}
	defer p.Stop()
	for i := range 2 {
		m, _, err := promiseRequest(p.Addr, testGET, 35*time.Second)
		if err != nil {
			return err
		}
		if err := libraryRefusal(m, k); err != nil {
			return err
		}
		if i == 0 && relays[0].ASGranted()+relays[1].ASGranted() == 0 {
			return notMeasured("neither relay saw a grant to withhold")
		}
	}
	_ = p.Stop()
	if n := relays[0].ProofRequests() + relays[1].ProofRequests(); n != 1 {
		return fmt.Errorf("lost answer with two listed KDCs: %d proofs across both, want one", n)
	}
	if len(up.Requests()) != 0 {
		return errors.New("forwarded without an answer to the proof")
	}
	return nil
}

var (
	typeExplanation = regexp.MustCompile("(?i)enctype|encryption[ _-]*type|\\betypes?\\b")
	typeProblem     = regexp.MustCompile("(?i)unsupported|not supported|unknown|invalid|empty|no[ _-]|unavailable|none|disallow|no-such|cannot|missing|intersection|not permitted|unusable")
	remoteType      = regexp.MustCompile("(?i)KDC_ERR_ETYPE_NOSUPP|KDC has no support|KDC.{0,20}\\b14\\b")
)

// Successful login detail and the KDC's own rejection are not local reports.
// An explicit diagnosis of the setting may share a line with the KDC code.
func localTypeReport(log, kind string) bool {
	setting := "default_" + strings.TrimSuffix(strings.TrimPrefix(kind, "empty-"), "-open") + "_enctypes"
	for _, line := range strings.Split(log, "\n") {
		if !typeExplanation.MatchString(line) || !typeProblem.MatchString(line) {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, setting) {
			return true
		}
		if strings.Contains(lower, "default_tkt_enctypes") || strings.Contains(lower, "default_tgs_enctypes") || remoteType.MatchString(line) {
			continue
		}
		return true
	}
	return false
}

func libraryRefusal(m *Message, k *env.KDC) error {
	if m.StatusCode != 500 && m.StatusCode != 503 {
		return fmt.Errorf("expected a Kerberos refusal, got %d", m.StatusCode)
	}
	response := string(m.RawHead) + string(m.Body) + fmt.Sprint(m.Trailers)
	for _, s := range []string{k.Password, k.User, k.Realm, k.Dir, "no-such-enctype"} {
		if s != "" && strings.Contains(response, s) {
			return errors.New("private configuration in the public refusal")
		}
	}
	return nil
}

func libraryLogin(ctx context.Context, cc *CaseContext, k, service *env.KDC, watch *env.KDCProxy, kind string, refuse bool) error {
	up, err := StartRecordingUpstream()
	if err != nil {
		return notMeasured("start upstream: %w", err)
	}
	defer up.Close()
	before := watch.ProofRequests()
	empty := strings.HasPrefix(kind, "empty-")
	// Also exercise a second request while the breaker is still closed.
	threshold := "1"
	if empty && !strings.HasSuffix(kind, "-open") {
		threshold = "10"
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-password-tries", "2", "-cb-threshold", threshold)
	if err != nil {
		var exit *exec.ExitError
		if empty && errors.As(err, &exit) && exit.ExitCode() == 1 && localTypeReport(err.Error(), kind) && len(up.Requests()) == 0 {
			return nil
		}
		return err
	}
	defer p.Stop()
	start := time.Now()
	m, end, err := promiseRequest(p.Addr, testGET, 35*time.Second)
	if err != nil {
		return err
	}
	if end.Sub(start) > 31*time.Second {
		return errors.New("login exceeded the attempt deadline and tolerance")
	}
	if n := watch.ProofRequests() - before; n > 2 {
		return fmt.Errorf("%d proofs exceed the budget of two", n)
	}
	reqs := up.Requests()
	if refuse {
		if err := libraryRefusal(m, k); err != nil {
			return err
		}
		if strings.HasPrefix(kind, "empty-tgs") {
			again, _, err := promiseRequest(p.Addr, testGET, 35*time.Second)
			if err != nil {
				return err
			}
			if err := libraryRefusal(again, k); err != nil {
				return err
			}
		}
		_ = p.Stop()
		if len(up.Requests()) != 0 {
			return errors.New("forwarded a request despite the refusal")
		}
		if empty && !localTypeReport(string(p.Stderr()), kind) {
			return errors.New("no local encryption type diagnostic")
		}
		return nil
	}
	if m.StatusCode != 200 || len(reqs) != 1 {
		return fmt.Errorf("want one authenticated GET, got %d and %d upstream requests", m.StatusCode, len(reqs))
	}
	_, err = verifyNegotiateHeader(service, reqs[0].Joined("Proxy-Authorization"), "GET")
	return err
}
