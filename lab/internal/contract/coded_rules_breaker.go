package contract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// Conformance cases for BREAKER rules in lab/spec/rules/breaker.md that the
// contract did not test, or tested only partly. Statuses and Proxy-Status
// error types of refusals belong to BREAKER-13 and are deliberately not
// judged here; only whether the request was forwarded or refused is observed.

func breakerKadmin(ctx context.Context, k *env.KDC, query string) error {
	var envList []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "KRB5_CONFIG", "KRB5_KDC_PROFILE", "KRB5CCNAME", "KRB5_KTNAME", "KRB5RCACHETYPE":
			continue
		}
		envList = append(envList, kv)
	}
	envList = append(envList,
		"KRB5_CONFIG="+k.Krb5Conf,
		"KRB5_KDC_PROFILE="+filepath.Join(k.Dir, "kdc.conf"),
		"KRB5CCNAME=FILE:"+filepath.Join(k.Dir, "ccache"),
		"KRB5_KTNAME="+k.Keytab,
	)
	cmd := exec.CommandContext(ctx, "kadmin.local", "-r", k.Realm, "-q", query)
	cmd.Env = envList
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("kadmin.local %q: %w: %s", query, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func breakerReadPID(k *env.KDC) (int, error) {
	data, err := os.ReadFile(filepath.Join(k.Dir, "kdc.pid"))
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("bad kdc pid %q: %w", strings.TrimSpace(string(data)), err)
	}
	return pid, nil
}

func breakerWaitASAtLeast(ctx context.Context, k *env.KDC, want int, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	for {
		got, err := k.ASReqs()
		if err != nil {
			return 0, err
		}
		if got >= want {
			return got, nil
		}
		if time.Now().After(deadline) {
			return got, fmt.Errorf("KDC AS_REQ lines %d, want at least %d", got, want)
		}
		select {
		case <-ctx.Done():
			return got, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func breakerMovedAS(ctx context.Context, k *env.KDC, before int, label string) (int, error) {
	deadline := time.Now().Add(2 * time.Second)
	var last int = before
	for {
		got, err := k.ASReqs()
		if err != nil {
			return before, err
		}
		last = got
		if got > before {
			return got, nil
		}
		if time.Now().After(deadline) {
			return last, fmt.Errorf("%s: no AS_REQ reached the KDC (count stayed %d)", label, before)
		}
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func breakerRefusal(m *Message, up *RecordingUpstream, wantReqs int, label string) error {
	if m == nil {
		return fmt.Errorf("%s: no response", label)
	}
	if m.StatusCode >= 200 && m.StatusCode < 300 {
		return fmt.Errorf("%s: request was forwarded/answered %d %q, want refused (status not judged)", label, m.StatusCode, string(m.Body))
	}
	if got := len(up.Requests()); got != wantReqs {
		return fmt.Errorf("%s: upstream requests %d, want %d", label, got, wantReqs)
	}
	return nil
}

func breakerSuccess(m *Message, up *RecordingUpstream, wantReqs int, label string) error {
	if m == nil {
		return fmt.Errorf("%s: no response", label)
	}
	if m.StatusCode != 200 || string(m.Body) != "OK" {
		return fmt.Errorf("%s: want forwarded 200 OK, got %d %q", label, m.StatusCode, string(m.Body))
	}
	if got := len(up.Requests()); got != wantReqs {
		return fmt.Errorf("%s: upstream requests %d, want %d", label, got, wantReqs)
	}
	return nil
}

func breakerRequest(ctx context.Context, p *env.Proxy, label string) (*Message, error) {
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	return m, nil
}

func breakerUnchangedKDC(ctx context.Context, k *env.KDC, as, tgs int, label string) error {
	if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
		return err
	}
	asNow, err := k.ASReqs()
	if err != nil {
		return err
	}
	tgsNow, err := k.TGSReqs()
	if err != nil {
		return err
	}
	if asNow != as || tgsNow != tgs {
		return fmt.Errorf("%s: KDC contacted, AS %d->%d TGS %d->%d", label, as, asNow, tgs, tgsNow)
	}
	return nil
}

// BREAKER-8:
//
//	"Given an attempt, when it ends in failure, then the count rises by one.
//	 When it ends in success, the count is zero. A void, a refusal, a client
//	 that leaves, an answer of the upstream, a granted TGT, a mark, a changed
//	 password and the passing of time leave the count as it is."
//
// BREAKER-1 case 2:
//
//	"password mode, no usable TGT is held, and the password is stopped |
//	 it is refused at once"
//
// This case replaces the sentence in FEAT-BREAKER-1 that says refusals count.
func runRuleBreaker8Refusals(ctx context.Context, cc *CaseContext) error {
	const threshold, cooldown = 3, 5 * time.Second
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
	pw, err := copyPasswordFile(k, "wrong-password-1\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil,
		"-password-file", pw,
		"-cb-threshold", fmt.Sprint(threshold),
		"-cb-timeout", cooldown.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	as, err := k.ASReqs()
	if err != nil {
		return err
	}

	// Two real failures (N-1), each with a distinct wrong value so the
	// rejection latch for one value cannot hide it from the breaker.
	for i := 1; i <= threshold-1; i++ {
		if i > 1 {
			if err := os.WriteFile(pw, []byte(fmt.Sprintf("wrong-password-%d\n", i)), 0o600); err != nil {
				return err
			}
		}
		m, err := breakerRequest(ctx, p, fmt.Sprintf("failure %d", i))
		if err != nil {
			return err
		}
		if err := breakerRefusal(m, up, 0, fmt.Sprintf("failure %d", i)); err != nil {
			return err
		}
		as, err = breakerWaitASAtLeast(ctx, k, as+1, 2*time.Second)
		if err != nil {
			return fmt.Errorf("failure %d: %w", i, err)
		}
	}

	// The file now holds the marked value: every request is refused locally
	// by BREAKER-1 case 2 and must not change the count.
	asBefore, err := k.ASReqs()
	if err != nil {
		return err
	}
	tgsBefore, err := k.TGSReqs()
	if err != nil {
		return err
	}
	for i := 0; i < 10; i++ {
		m, err := breakerRequest(ctx, p, fmt.Sprintf("local refusal %d", i+1))
		if err != nil {
			return err
		}
		if err := breakerRefusal(m, up, 0, fmt.Sprintf("local refusal %d", i+1)); err != nil {
			return err
		}
	}
	if err := breakerUnchangedKDC(ctx, k, asBefore, tgsBefore, "ten local refusals"); err != nil {
		return err
	}

	// A corrected value is not the marked one. The next request must log in
	// at once and succeed, without waiting for C.
	if err := os.WriteFile(pw, []byte(k.Password+"\n"), 0o600); err != nil {
		return err
	}
	t0 := time.Now()
	m, err := breakerRequest(ctx, p, "after corrected password")
	elapsed := time.Since(t0)
	if err != nil {
		return err
	}
	if err := breakerSuccess(m, up, 1, "after corrected password"); err != nil {
		return err
	}
	asAfter, err := k.ASReqs()
	if err != nil {
		return err
	}
	if asAfter <= asBefore {
		return fmt.Errorf("after corrected password: no login reached KDC (AS_REQ %d, was %d)", asAfter, asBefore)
	}
	if elapsed > 2*time.Second {
		return fmt.Errorf("after corrected password: took %s to log in and forward, want at once without waiting for C=%s (refusals must not count)", elapsed.Round(time.Millisecond), cooldown)
	}
	return nil
}

// BREAKER-8:
//
//	"When it ends in success, the count is zero." A success is "in this
//	 attempt, the KDC has granted a usable service ticket. A TGT alone is no
//	 success."
func runRuleBreaker8SuccessClears(ctx context.Context, cc *CaseContext) error {
	var failures []error

	// Part A: a TGT granted while the service ticket fails is a failure, not
	// a success. Two failures with N=2 open the breaker.
	{
		label := "TGT-without-service-ticket"
		k, err := startFreshKDC(ctx)
		if err != nil {
			return err
		}
		up, err := StartRecordingUpstream()
		if err != nil {
			_ = k.Stop()
			return err
		}
		pw, err := copyPasswordFile(k, "wrong-password-1\n", 0o600)
		if err != nil {
			up.Close()
			_ = k.Stop()
			return err
		}
		p, err := cc.startProxy(ctx, k, up.Addr, nil,
			"-password-file", pw, "-cb-threshold", "2", "-cb-timeout", "4s")
		if err != nil {
			up.Close()
			_ = k.Stop()
			return err
		}
		as, err := k.ASReqs()
		if err != nil {
			_ = p.Stop()
			up.Close()
			_ = k.Stop()
			return err
		}
		m, err := breakerRequest(ctx, p, label+" first failure")
		if err == nil {
			err = breakerRefusal(m, up, 0, label+" first failure")
		}
		if err == nil {
			as, err = breakerWaitASAtLeast(ctx, k, as+1, 2*time.Second)
		}
		if err == nil {
			err = os.WriteFile(pw, []byte(k.Password+"\n"), 0o600)
		}
		if err == nil {
			// Disallow the service principal's tickets: AS grants a TGT,
			// the TGS answers error 7 and no service ticket is granted.
			err = breakerKadmin(ctx, k, "modprinc -allow_tix "+k.SPN)
		}
		var tgsBefore int
		if err == nil {
			if err = sleepCtx(ctx, 50*time.Millisecond); err != nil {
				_ = err
			}
			tgsBefore, err = k.TGSReqs()
		}
		if err == nil {
			m, err = breakerRequest(ctx, p, label+" TGT-only attempt")
		}
		if err == nil {
			err = breakerRefusal(m, up, 0, label+" TGT-only attempt")
		}
		if err == nil {
			var as2 int
			as2, err = breakerWaitASAtLeast(ctx, k, as+1, 2*time.Second)
			if err == nil {
				as = as2
			}
		}
		var tgsAfterFail int
		if err == nil {
			tgsAfterFail, err = k.TGSReqs()
		}
		if err == nil && tgsAfterFail <= tgsBefore {
			err = fmt.Errorf("%s: TGS was not attempted after the AS success (TGS_REQ %d, was %d)", label, tgsAfterFail, tgsBefore)
		}
		if err == nil {
			err = breakerKadmin(ctx, k, "modprinc +allow_tix "+k.SPN)
		}
		if err == nil {
			// If the TGT-only attempt counted as failure, count is now 2=N
			// and the breaker is open. A request with a usable TGT but no
			// service ticket must be refused locally.
			m, err = breakerRequest(ctx, p, label+" after TGT-only failure")
			if err == nil {
				err = breakerRefusal(m, up, 0, label+" after TGT-only failure")
			}
			if err == nil {
				err = breakerUnchangedKDC(ctx, k, as, tgsAfterFail, label+" breaker-open request")
			}
		}
		_ = p.Stop()
		up.Close()
		_ = k.Stop()
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", label, err))
		}
	}

	// Part B: N-1 failures, a real success (TGT and service ticket), wait
	// until both tickets are past their end, N-1 failures; the breaker must
	// still be closed.
	{
		label := "success-clears-count"
		const lifetime = 6 * time.Second
		k, err := env.StartKDCWithOptions(ctx, env.KDCOptions{TicketLifetime: lifetime})
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: start KDC: %w", label, err))
		} else {
			up, err := StartRecordingUpstream()
			if err != nil {
				_ = k.Stop()
				return errors.Join(append(failures, fmt.Errorf("%s: start upstream: %w", label, err))...)
			}
			pw, err := copyPasswordFile(k, "wrong-password-1\n", 0o600)
			if err != nil {
				up.Close()
				_ = k.Stop()
				return errors.Join(append(failures, err)...)
			}
			p, err := cc.startProxy(ctx, k, up.Addr, nil,
				"-password-file", pw, "-cb-threshold", "3", "-cb-timeout", "5s")
			if err != nil {
				up.Close()
				_ = k.Stop()
				return errors.Join(append(failures, err)...)
			}
			var taskErr error
			as, _ := k.ASReqs()
			for i := 1; i <= 2 && taskErr == nil; i++ {
				if i > 1 {
					if taskErr = os.WriteFile(pw, []byte(fmt.Sprintf("wrong-password-%d\n", i)), 0o600); taskErr != nil {
						break
					}
				}
				var m *Message
				m, taskErr = breakerRequest(ctx, p, fmt.Sprintf("%s failure %d", label, i))
				if taskErr == nil {
					taskErr = breakerRefusal(m, up, 0, fmt.Sprintf("%s failure %d", label, i))
				}
				if taskErr == nil {
					as, taskErr = breakerWaitASAtLeast(ctx, k, as+1, 2*time.Second)
				}
			}
			// Real success.
			if taskErr == nil {
				taskErr = os.WriteFile(pw, []byte(k.Password+"\n"), 0o600)
			}
			if taskErr == nil {
				var m *Message
				m, taskErr = breakerRequest(ctx, p, label+" success")
				if taskErr == nil {
					taskErr = breakerSuccess(m, up, 1, label+" success")
				}
				if taskErr == nil {
					as, taskErr = breakerWaitASAtLeast(ctx, k, as+1, 2*time.Second)
				}
			}
			// Wait beyond the end of both the TGT and the service ticket.
			if taskErr == nil {
				taskErr = sleepCtx(ctx, lifetime+time.Second)
			}
			// Two failures after the success. Both must reach the KDC: if
			// the success had not cleared the old count, the first would open
			// the breaker and the second would be refused locally.
			if taskErr == nil {
				if taskErr = os.WriteFile(pw, []byte("wrong-password-3\n"), 0o600); taskErr != nil {
					_ = taskErr
				}
			}
			for i := 3; i <= 4 && taskErr == nil; i++ {
				if i > 3 {
					if taskErr = os.WriteFile(pw, []byte(fmt.Sprintf("wrong-password-%d\n", i)), 0o600); taskErr != nil {
						break
					}
				}
				asBefore, _ := k.ASReqs()
				var m *Message
				m, taskErr = breakerRequest(ctx, p, fmt.Sprintf("%s post-success failure %d", label, i))
				if taskErr == nil {
					taskErr = breakerRefusal(m, up, 1, fmt.Sprintf("%s post-success failure %d", label, i))
				}
				if taskErr == nil {
					if _, err := breakerMovedAS(ctx, k, asBefore, fmt.Sprintf("%s post-success failure %d", label, i)); err != nil {
						taskErr = err
					}
				}
				if taskErr == nil {
					as, _ = k.ASReqs()
				}
			}
			// With the count cleared by the success, 2 failures leave the
			// breaker closed and the corrected password succeeds at once.
			if taskErr == nil {
				taskErr = os.WriteFile(pw, []byte(k.Password+"\n"), 0o600)
			}
			if taskErr == nil {
				var m *Message
				m, taskErr = breakerRequest(ctx, p, label+" final success")
				if taskErr == nil {
					taskErr = breakerSuccess(m, up, 2, label+" final success")
				}
				if taskErr == nil {
					if _, err := breakerMovedAS(ctx, k, as, label+" final success login"); err != nil {
						taskErr = err
					}
				}
			}
			_ = p.Stop()
			up.Close()
			_ = k.Stop()
			if taskErr != nil {
				failures = append(failures, fmt.Errorf("%s: %w", label, taskErr))
			}
		}
	}
	return errors.Join(failures...)
}

// BREAKER-8:
//
//	"Any final KDC error, such as 24, or 18 (locked), 23 (expired), 37 (clock
//	 skew) | failure" and "when it ends in failure, then the count rises by
//	 one." BREAKER-9: "Given a failure that ends at time T and leaves the
//	 count at N or more, then the breaker is open from T until T + C."
func runRuleBreaker8FinalErrors(ctx context.Context, cc *CaseContext) error {
	var failures []error
	type sub struct {
		label  string
		kadmin string
	}
	subs := []sub{
		{"kdc-error-18", "modprinc -allow_tix"},
		{"kdc-error-23", "modprinc -pwexpire yesterday"},
	}
	const threshold = 2
	for _, sc := range subs {
		label := sc.label
		k, err := startFreshKDC(ctx)
		if err != nil {
			return err
		}
		up, err := StartRecordingUpstream()
		if err != nil {
			_ = k.Stop()
			return err
		}
		pw, err := copyPasswordFile(k, k.Password+"\n", 0o600)
		if err != nil {
			up.Close()
			_ = k.Stop()
			return err
		}
		p, err := cc.startProxy(ctx, k, up.Addr, nil,
			"-password-file", pw, "-cb-threshold", fmt.Sprint(threshold), "-cb-timeout", "4s")
		if err != nil {
			up.Close()
			_ = k.Stop()
			return err
		}
		var taskErr error
		if err = breakerKadmin(ctx, k, sc.kadmin+" "+k.User); err != nil {
			taskErr = fmt.Errorf("produce %s: %w", label, err)
		}
		as, _ := k.ASReqs()
		for i := 1; i <= threshold && taskErr == nil; i++ {
			asBefore, _ := k.ASReqs()
			var m *Message
			m, taskErr = breakerRequest(ctx, p, fmt.Sprintf("%s failure %d", label, i))
			if taskErr == nil {
				taskErr = breakerRefusal(m, up, 0, fmt.Sprintf("%s failure %d", label, i))
			}
			if taskErr == nil {
				as, taskErr = breakerWaitASAtLeast(ctx, k, asBefore+1, 2*time.Second)
			}
		}
		if taskErr == nil {
			tgs, _ := k.TGSReqs()
			if err := sleepCtx(ctx, 50*time.Millisecond); err != nil {
				_ = err
			}
			asNow, _ := k.ASReqs()
			tgsNow, _ := k.TGSReqs()
			var m *Message
			m, taskErr = breakerRequest(ctx, p, label+" after N failures")
			if taskErr == nil {
				taskErr = breakerRefusal(m, up, 0, label+" after N failures")
			}
			if taskErr == nil {
				taskErr = breakerUnchangedKDC(ctx, k, max(asNow, as), max(tgsNow, tgs), label+" breaker-open request")
			}
		}
		_ = p.Stop()
		up.Close()
		_ = k.Stop()
		if taskErr != nil {
			failures = append(failures, fmt.Errorf("%s: %w", label, taskErr))
		}
	}
	return errors.Join(failures...)
}

// BREAKER-9:
//
//	"Given a failure that ends at time T and leaves the count at N or more,
//	 then the breaker is open from T until T + C. At T + C it is closed. No
//	 other event opens it, and none closes it earlier. In particular these do
//	 not: a refusal, a new password, a new kinit, a client that leaves, and a
//	 step of the system clock."
func runRuleBreaker9Events(ctx context.Context, cc *CaseContext) error {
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
	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil,
		"-password-file", pw, "-cb-threshold", "1", "-cb-timeout", cooldown.String())
	if err != nil {
		return err
	}
	defer p.Stop()

	// Trip the breaker with one failure.
	m, err := breakerRequest(ctx, p, "trip breaker")
	if err != nil {
		return err
	}
	if err := breakerRefusal(m, up, 0, "trip breaker"); err != nil {
		return err
	}
	tEnd := time.Now()
	asOpen, err := breakerWaitASAtLeast(ctx, k, 1, 2*time.Second)
	if err != nil {
		return fmt.Errorf("trip breaker: %w", err)
	}
	asOpen, _ = k.ASReqs()
	tgsOpen, _ := k.TGSReqs()

	// Event 1: corrected password file.
	if err := os.WriteFile(pw, []byte(k.Password+"\n"), 0o600); err != nil {
		return err
	}
	// Event 2: a refusal while the breaker is open (the corrected password
	// must still be refused because the breaker is open).
	m, err = breakerRequest(ctx, p, "cool-down refusal")
	if err != nil {
		return err
	}
	if err := breakerRefusal(m, up, 0, "cool-down refusal"); err != nil {
		return err
	}
	// Event 3: a client that leaves after sending a request, without waiting
	// for the answer.
	leaver, err := net.DialTimeout("tcp", p.Addr, 3*time.Second)
	if err != nil {
		return fmt.Errorf("cool-down client leave dial: %w", err)
	}
	_ = leaver.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(leaver, testGET); err != nil {
		_ = leaver.Close()
		return fmt.Errorf("cool-down client leave write: %w", err)
	}
	time.Sleep(30 * time.Millisecond)
	closeRuleReset(leaver)

	// Check at 1 s: still open, no KDC contact.
	if wait := time.Until(tEnd.Add(1 * time.Second)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	m, err = breakerRequest(ctx, p, "check at 1s")
	if err != nil {
		return err
	}
	if err := breakerRefusal(m, up, 0, "check at 1s (breaker must still be open)"); err != nil {
		return err
	}
	if err := breakerUnchangedKDC(ctx, k, asOpen, tgsOpen, "cool-down events must not move the breaker"); err != nil {
		return err
	}

	// Check after C + 1 s: closed, admits a probe, and the corrected
	// password logs in.
	if wait := time.Until(tEnd.Add(cooldown + time.Second)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	m, err = breakerRequest(ctx, p, "probe after C")
	if err != nil {
		return err
	}
	if err := breakerSuccess(m, up, 1, "probe after C (breaker must be closed)"); err != nil {
		return err
	}
	asAfter, _ := k.ASReqs()
	if asAfter <= asOpen {
		return fmt.Errorf("probe after C did not reach the KDC: AS_REQ %d, was %d", asAfter, asOpen)
	}
	return nil
}

// BREAKER-9:
//
//	"The first request after C starts a probe... A failed probe leaves the
//	 count at N or more, so it opens the breaker for a new C. A successful
//	 one clears the count."
func runRuleBreaker9FailedProbe(ctx context.Context, cc *CaseContext) error {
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
	pw, err := copyPasswordFile(k, "wrong-password-1\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil,
		"-password-file", pw, "-cb-threshold", "1", "-cb-timeout", cooldown.String())
	if err != nil {
		return err
	}
	defer p.Stop()

	// Trip the breaker.
	m, err := breakerRequest(ctx, p, "trip breaker")
	if err != nil {
		return err
	}
	if err := breakerRefusal(m, up, 0, "trip breaker"); err != nil {
		return err
	}
	tTrip := time.Now()
	as, err := breakerWaitASAtLeast(ctx, k, 1, 2*time.Second)
	if err != nil {
		return fmt.Errorf("trip breaker: %w", err)
	}
	// Wait past the first C so the breaker is closed.
	if wait := time.Until(tTrip.Add(cooldown + time.Second)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	// A new unmarked wrong value makes the half-open probe fail.
	if err := os.WriteFile(pw, []byte("wrong-password-2\n"), 0o600); err != nil {
		return err
	}
	asBeforeProbe, _ := k.ASReqs()
	m, err = breakerRequest(ctx, p, "failed probe")
	if err != nil {
		return err
	}
	tProbe := time.Now()
	if err := breakerRefusal(m, up, 0, "failed probe"); err != nil {
		return err
	}
	asAfterProbe, err := breakerMovedAS(ctx, k, asBeforeProbe, "failed probe")
	if err != nil {
		return err
	}
	_ = as
	// Corrected file: a request at 1 s must still be refused by the new open
	// period; a request after the new C + 1 s must succeed as the probe.
	if err := os.WriteFile(pw, []byte(k.Password+"\n"), 0o600); err != nil {
		return err
	}
	if wait := time.Until(tProbe.Add(1 * time.Second)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	tgsAfterProbe, _ := k.TGSReqs()
	m, err = breakerRequest(ctx, p, "check 1s after failed probe")
	if err != nil {
		return err
	}
	if err := breakerRefusal(m, up, 0, "check 1s after failed probe (breaker must reopen for a new C)"); err != nil {
		return err
	}
	if err := breakerUnchangedKDC(ctx, k, asAfterProbe, tgsAfterProbe, "1s after failed probe"); err != nil {
		return err
	}
	if wait := time.Until(tProbe.Add(cooldown + time.Second)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
	m, err = breakerRequest(ctx, p, "probe after new C")
	if err != nil {
		return err
	}
	if err := breakerSuccess(m, up, 1, "probe after new C"); err != nil {
		return err
	}
	if asFinal, _ := k.ASReqs(); asFinal <= asAfterProbe {
		return fmt.Errorf("probe after new C did not reach KDC: AS_REQ %d, was %d", asFinal, asAfterProbe)
	}
	return nil
}

// BREAKER-1:
//
//	Case 1: "an attempt has not ended | the request joins it"
//	Case 2: "password mode, no usable TGT is held, and the password is
//	         stopped | it is refused at once"
//	"The value is read anew in this step. If it is missing, case 2 does not
//	 fit."
//
// BREAKER-2 (c): "after a failure, the request that started the attempt is
//
//	refused, and each other one is refused or is judged by BREAKER-1 as if it
//	arrived now."
func runRuleBreaker1JoinAndMissing(ctx context.Context, cc *CaseContext) error {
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
	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, up.Addr, nil,
		"-password-file", pw, "-cb-threshold", "1000", "-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()

	// Part A: a burst of simultaneous requests while the KDC refuses. Freeze
	// the KDC while all requests arrive so they are in flight together, then
	// resume it to answer the single attempt. One login attempt produces one
	// or two AS requests (proof first is a SHOULD departure, no fault); one
	// admission per request produces at least ten.
	pid, err := breakerReadPID(k)
	if err != nil {
		return err
	}
	const n = 10
	conns := make([]net.Conn, n)
	for i := range conns {
		c, err := net.DialTimeout("tcp", p.Addr, 3*time.Second)
		if err != nil {
			for j := 0; j < i; j++ {
				_ = conns[j].Close()
			}
			return fmt.Errorf("burst pre-dial %d: %w", i+1, err)
		}
		conns[i] = c
	}
	asBefore, _ := k.ASReqs()
	tgsBefore, _ := k.TGSReqs()
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		for _, c := range conns {
			_ = c.Close()
		}
		return fmt.Errorf("SIGSTOP KDC: %w", err)
	}
	resumed := false
	resume := func() {
		if !resumed {
			_ = syscall.Kill(pid, syscall.SIGCONT)
			resumed = true
		}
	}
	defer resume()

	type burstResult struct {
		m   *Message
		err error
	}
	results := make([]burstResult, n)
	start := make(chan struct{})
	var wrote, done sync.WaitGroup
	for i := range conns {
		wrote.Add(1)
		done.Add(1)
		go func(i int) {
			defer done.Done()
			<-start
			c := conns[i]
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(c, testGET); err != nil {
				wrote.Done()
				results[i].err = fmt.Errorf("write: %w", err)
				return
			}
			wrote.Done()
			m, err := ReadResponse(bufio.NewReader(c), false)
			results[i] = burstResult{m: m, err: err}
		}(i)
	}
	close(start)
	wrote.Wait()
	// Let the proxy read all ten requests and join them to the blocked
	// attempt before the KDC resumes.
	if err := sleepCtx(ctx, 800*time.Millisecond); err != nil {
		resume()
		for _, c := range conns {
			_ = c.Close()
		}
		return err
	}
	resume()
	waitDone := make(chan struct{})
	go func() {
		done.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(10 * time.Second):
		for _, c := range conns {
			_ = c.Close()
		}
		return errors.New("burst clients did not all receive an answer within 10s")
	}
	for i, c := range conns {
		_ = c.Close()
		if results[i].err != nil {
			return fmt.Errorf("burst client %d: %w", i+1, results[i].err)
		}
		if err := breakerRefusal(results[i].m, up, 0, fmt.Sprintf("burst client %d", i+1)); err != nil {
			return err
		}
	}
	// Let the KDC log any queued requests that a faulty proxy may have sent.
	if err := sleepCtx(ctx, 250*time.Millisecond); err != nil {
		return err
	}
	asAfterBurst, err := k.ASReqs()
	if err != nil {
		return err
	}
	delta := asAfterBurst - asBefore
	if delta < 1 {
		return fmt.Errorf("burst: no login attempt reached KDC (AS_REQ delta %d)", delta)
	}
	if delta > 2 {
		return fmt.Errorf("burst: %d AS_REQ lines for one login attempt; want one attempt (1 or 2 lines), got one per joined request", delta)
	}
	if tgsNow, _ := k.TGSReqs(); tgsNow != tgsBefore {
		return fmt.Errorf("burst: TGS_REQ count changed %d->%d", tgsBefore, tgsNow)
	}

	// A later request with the now marked password is refused locally by
	// case 2 and must not try another login.
	m, err := breakerRequest(ctx, p, "after failed burst with same password")
	if err != nil {
		return err
	}
	if err := breakerRefusal(m, up, 0, "after failed burst with same password"); err != nil {
		return err
	}
	if err := breakerUnchangedKDC(ctx, k, asAfterBurst, tgsBefore, "later request with marked password"); err != nil {
		return err
	}

	// Part B: a missing password file. It is not a stopped value, so case 2
	// does not fit. The request is refused, no proof is made, and restoring
	// the correct file lets the next request log in.
	if err := os.Remove(pw); err != nil {
		return fmt.Errorf("remove password file: %w", err)
	}
	asBeforeMissing, _ := k.ASReqs()
	tgsBeforeMissing, _ := k.TGSReqs()
	m, err = breakerRequest(ctx, p, "missing password file")
	if err != nil {
		return err
	}
	if err := breakerRefusal(m, up, 0, "missing password file"); err != nil {
		return err
	}
	if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
		return err
	}
	asAfterMissing, _ := k.ASReqs()
	tgsAfterMissing, _ := k.TGSReqs()
	if asAfterMissing-asBeforeMissing > 1 {
		return fmt.Errorf("missing password file: %d AS_REQ lines, want no proof (at most one AS request without a proof)", asAfterMissing-asBeforeMissing)
	}
	if tgsAfterMissing != tgsBeforeMissing {
		return fmt.Errorf("missing password file: TGS_REQ count changed %d->%d", tgsBeforeMissing, tgsAfterMissing)
	}
	if err := os.WriteFile(pw, []byte(k.Password+"\n"), 0o600); err != nil {
		return err
	}
	asBeforeRestore, _ := k.ASReqs()
	m, err = breakerRequest(ctx, p, "restored password file")
	if err != nil {
		return err
	}
	if err := breakerSuccess(m, up, 1, "restored password file"); err != nil {
		return err
	}
	if _, err := breakerMovedAS(ctx, k, asBeforeRestore, "restored password file login"); err != nil {
		return err
	}
	return nil
}

func init() {
	registerCoded(CodedCase{
		ID: "rule-breaker-8-refusals-count", Catalogue: "FEAT-RULE-10", Parallel: true,
		Catches: "counts local refusals of a stopped password toward the breaker, opening it before N real failures; replaces FEAT-BREAKER-1's refusal-count sentence",
		Run:     runRuleBreaker8Refusals,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-8-success-clears", Catalogue: "FEAT-RULE-11", Parallel: true,
		Catches: "does not clear the failure count on a service-ticket success, or treats a TGT-only attempt as a success",
		Run:     runRuleBreaker8SuccessClears,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-8-final-errors", Catalogue: "FEAT-RULE-12", Parallel: true,
		Catches: "does not count KDC final errors 18 (revoked) and 23 (key expired) as failures opening the breaker after N",
		Run:     runRuleBreaker8FinalErrors,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-9-events", Catalogue: "FEAT-RULE-13",
		Catches: "closes the breaker before C on a refusal, corrected password file or leaving client, or keeps it open past C",
		Run:     runRuleBreaker9Events,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-9-failed-probe", Catalogue: "FEAT-RULE-14",
		Catches: "does not reopen the breaker for a full new C after a failed probe",
		Run:     runRuleBreaker9FailedProbe,
	})
	registerCoded(CodedCase{
		ID: "rule-breaker-1-join-and-missing", Catalogue: "FEAT-RULE-15", Parallel: true,
		Catches: "starts one login per joined request in a burst, counts a missing password as stopped, or sends a proof with a missing password",
		Run:     runRuleBreaker1JoinAndMissing,
	})
}
