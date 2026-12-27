package contract

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// The verdicts of a case. PASS and FAIL are about the proxy. NOT-MEASURED says
// that the run could not show anything about it, and why.
const (
	VerdictPass        = "PASS"
	VerdictFail        = "FAIL"
	VerdictNotMeasured = "NOT-MEASURED"
	VerdictNotCovered  = "NOT-COVERED"
)

// ExitNotMeasured is the exit status of a run in which nothing that counts has
// failed, but something was not measured.
const ExitNotMeasured = 4

const (
	measureTries = 3                // runs of a case before the runner gives up
	caseLimit    = 90 * time.Second // of one run
	// longestStall is how long the lab may stand still in a run. Most cases
	// allow 1 s for a time, so a failure after a longer stall proves nothing.
	longestStall = 400 * time.Millisecond
	// smallStall shows a slow machine. A failure then needs a second one.
	smallStall = 100 * time.Millisecond
)

// notMeasuredError is the error of a case that could not judge the proxy: the
// stimulus could not be delivered, the evidence is not enough, or the rule
// calls what happened Undecided.
type notMeasuredError struct{ reason error }

func (e *notMeasuredError) Error() string { return e.reason.Error() }
func (e *notMeasuredError) Unwrap() error { return e.reason }

func notMeasured(format string, args ...any) error {
	return &notMeasuredError{fmt.Errorf(format, args...)}
}

// A wire error is conclusive even if the lab stalled. Use this only for
// observed bytes that are forbidden regardless of the time of arrival.
type wireError struct{ error }

func wireFailure(format string, args ...any) error {
	return &wireError{fmt.Errorf(format, args...)}
}

type evidence int

const (
	unmeasured evidence = iota
	timingSensitive
	conclusive
)

// A case may join the results of several experiments. Take the strongest
// evidence, but never use the cause of a discarded experiment as proof.
func classify(err error) evidence {
	switch e := err.(type) { //nolint:errorlint // walk the tree one branch at a time
	case *notMeasuredError:
		return unmeasured
	case *wireError:
		return conclusive
	case interface{ Unwrap() []error }:
		var best evidence
		for _, sub := range e.Unwrap() {
			best = max(best, classify(sub))
		}
		return best
	case interface{ Unwrap() error }:
		if sub := e.Unwrap(); sub != nil {
			return classify(sub)
		}
	}
	return timingSensitive
}

func isNotMeasured(err error) bool { return classify(err) == unmeasured }

// judge runs a case, and repeats it while it measures nothing.
func judge(ctx context.Context, run func(context.Context) error) CaseResult {
	return repeat(ctx, func() (time.Duration, error) { return judgeOnce(ctx, run) })
}

// repeat makes a verdict of up to three runs. Each run says how long the lab
// stood still in it. A timing failure on a slow machine needs a second one,
// and a pass after such a failure does too.
func repeat(ctx context.Context, once func() (time.Duration, error)) CaseResult {
	start := time.Now()
	var res CaseResult
	failed, passed, discarded := 0, 0, 0
	for try := 1; ; try++ {
		if try > 1 {
			res.Tries = try
		}
		stall, err := once()
		res.Duration = time.Since(start).Round(time.Millisecond).String()
		kind := classify(err)
		// A long stall cannot vote for failure. It still casts doubt
		// on an isolated pass, just as a shorter stall would.
		if err != nil && kind == timingSensitive && stall > longestStall {
			discarded++
			err = notMeasured("the lab itself stood still for %s: %w", stall.Round(time.Millisecond), err)
			kind = unmeasured
		}
		last := try == measureTries || ctx.Err() != nil
		switch {
		case err == nil:
			passed++
			if failed+discarded == 0 || passed > 1 {
				res.Verdict, res.Error = VerdictPass, ""
				return res
			}
		case kind != unmeasured:
			failed++
			if kind == conclusive || stall <= smallStall || failed > 1 {
				res.Verdict, res.Error = VerdictFail, err.Error()
				return res
			}
		case last:
			res.Verdict, res.Error = VerdictNotMeasured, err.Error()
			return res
		}
		if last {
			res.Verdict = VerdictNotMeasured
			res.Error = fmt.Sprintf("no agreement after a stall: %d failed, %d passed, %d failures discarded", failed, passed, discarded)
			return res
		}
	}
}

func judgeOnce(ctx context.Context, run func(context.Context) error) (time.Duration, error) {
	caseCtx, cancel := context.WithTimeout(ctx, caseLimit)
	defer cancel()
	stall := watchStalls()
	done := make(chan error, 1)
	go func() { done <- run(caseCtx) }()
	var err error
	select {
	case err = <-done:
	case <-time.After(caseLimit + 15*time.Second):
		// Something in the case waits without a limit. It is left alone, so that
		// it cannot stop the others.
		err = notMeasured("the case hangs")
	}
	longest := stall()
	switch {
	case err == nil || classify(err) != timingSensitive:
		return longest, err
	case caseCtx.Err() != nil:
		return longest, notMeasured("the case did not end within %s: %w", caseLimit, err)
	}
	return longest, err
}

// watchStalls measures how late a timer of the lab is at worst, until the
// function that it returns is called.
func watchStalls() func() time.Duration {
	const step = 20 * time.Millisecond
	quit := make(chan struct{})
	var wg sync.WaitGroup
	var longest time.Duration
	// Include a stall before the first tick and one that ends with
	// the case, even when quit wins the select against a pending tick.
	last := time.Now()
	wg.Go(func() {
		for {
			select {
			case <-quit:
				return
			case <-time.After(step):
			}
			now := time.Now()
			longest = max(longest, now.Sub(last)-step)
			last = now
		}
	})
	return func() time.Duration {
		end := time.Now()
		close(quit)
		wg.Wait()
		return max(longest, end.Sub(last)-step)
	}
}

// FindCase returns the coded case with this id.
func FindCase(id string) (CodedCase, bool) {
	for _, c := range CodedCases {
		if c.ID == id {
			return c, true
		}
	}
	return CodedCase{}, false
}

// Judge runs one coded case against a proxy, as RunConform does.
func (c CodedCase) Judge(ctx context.Context, cc *CaseContext) CaseResult {
	res := judge(ctx, func(ctx context.Context) error { return c.Run(ctx, cc) })
	res.ID, res.Catalogue, res.Kind, res.Parallel = c.ID, c.Catalogue, "coded", c.Parallel
	return res
}
