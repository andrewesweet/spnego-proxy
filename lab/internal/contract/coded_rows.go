package contract

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// Hold the input fixed apart from the final KDC error. In particular,
// a TGT is available and the breaker is closed for every reply.
func namedErrors(ctx context.Context, cc *CaseContext) error {
	var failures []error
	if err := unknownUser(ctx, cc); err != nil {
		failures = append(failures, fmt.Errorf("login error 6: %w", err))
	}
	for _, code := range []byte{6, 7, 23, 12} {
		if err := finalError(ctx, cc, code); err != nil {
			failures = append(failures, fmt.Errorf("error %d: %w", code, err))
		}
	}
	return errors.Join(failures...)
}

func unknownUser(ctx context.Context, cc *CaseContext) error {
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
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-user", "unknown-user")
	if err != nil {
		return err
	}
	defer p.Stop()
	m, err := breakerRequest(ctx, p, "unknown user")
	if err != nil {
		return err
	}
	if len(up.Requests()) != 0 {
		return wireFailure("upstream reached for unknown user")
	}
	if n, err := k.ASReqs(); err != nil || n == 0 {
		return notMeasured("no AS request for unknown user")
	}
	return cc.refused(m, "unknown user", 500, 0, credentialErrBody)
}

func finalError(ctx context.Context, cc *CaseContext, code byte) error {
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
	relay, err := startR2KDCErrorRelay(k, code)
	if err != nil {
		return err
	}
	defer relay.Close()
	if err := r2SetKDCAddress(k, relay.Port()); err != nil {
		return err
	}
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-spn", "HTTP/nonexistent")
	if err != nil {
		return err
	}
	defer p.Stop()
	m, err := breakerRequest(ctx, p, "missing service")
	if err != nil {
		return err
	}
	if relay.Rewrites() == 0 {
		return notMeasured("no TGS error to classify")
	}
	if len(up.Requests()) != 0 {
		return wireFailure("request reached the upstream after error %d", code)
	}
	if code == 12 {
		return cc.refused(m, "other error", 503, time.Second, negotiationTemporary)
	}
	return cc.refused(m, fmt.Sprintf("KDC error %d", code), 500, 0, negotiationErrBody)
}

func longestWait(ctx context.Context, cc *CaseContext) error {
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
	var failures []error
	for _, pair := range [][2]int{{1, 12}, {1, 4}, {3, 12}} {
		n, z := pair[0], time.Duration(pair[1])*time.Second
		pw, err := copyPasswordFile(k, "wrong\n", 0600)
		if err != nil {
			return err
		}
		p, err := cc.startProxy(ctx, k, up.Addr, nil, "-cb-threshold", fmt.Sprint(n), "-cb-timeout", "8s", "-password-file", pw, "-password-tries", "1", "-password-pause", z.String())
		if err != nil {
			return err
		}
		defer p.Stop()
		m, err := breakerRequest(ctx, p, "first proof")
		if err != nil {
			return err
		}
		end := time.Now()
		if err := cc.refused(m, "marked value before C or Z", 500, 0, credentialErrBody); err != nil {
			return err
		}
		before := countKDC(relay)
		if err := os.WriteFile(pw, []byte(k.Password+"\n"), 0600); err != nil {
			return err
		}
		wait := z
		if n == 1 {
			wait = max(wait, 8*time.Second)
		}
		for i := range 2 {
			if i == 1 {
				if err := sleepCtx(ctx, 2200*time.Millisecond); err != nil {
					return err
				}
			}
			m, err = breakerRequest(ctx, p, "new value")
			if err != nil {
				return err
			}
			rest := wait - time.Since(end)
			if rest <= time.Second {
				return notMeasured("the pause expired during the check")
			}
			if err := cc.refused(m, fmt.Sprintf("N=%d Z=%s", n, z), 503, rest, ""); err != nil {
				failures = append(failures, err)
			}
		}
		if err := silentKDC(ctx, relay, before, "during the pause"); err != nil {
			failures = append(failures, err)
		}
	}
	if len(up.Requests()) != 0 {
		failures = append(failures, wireFailure("upstream reached while no password proof was allowed"))
	}
	return errors.Join(failures...)
}

func init() {
	registerCoded(CodedCase{ID: "rule-breaker-13-final-error", Catalogue: "FEAT-RULE-15", Catches: "confuses named KDC errors and transient failures or names a wait other than one second", Parallel: true, Run: namedErrors})
	registerCoded(CodedCase{ID: "rule-breaker-13-longest-wait", Catalogue: "FEAT-RULE-31", Catches: "ignores a marked value, uses the shorter clock or repeats the initial Retry-After", Parallel: true, Run: longestWait})
}
