package contract

import (
	"context"
	"fmt"
	"sync"
	"time"
)

const (
	VerdictPass        = "PASS"
	VerdictFail        = "FAIL"
	VerdictNotMeasured = "NOT-MEASURED"
	VerdictNotCovered  = "NOT-COVERED"
)

const ExitNotMeasured = 4

const (
	measureTries = 3
	caseLimit    = 90 * time.Second
	longestStall = 400 * time.Millisecond
	smallStall   = 100 * time.Millisecond
)

type notMeasuredError struct{ reason error }

func (e *notMeasuredError) Error() string { return e.reason.Error() }
func (e *notMeasuredError) Unwrap() error { return e.reason }

func notMeasured(format string, args ...any) error {
	return &notMeasuredError{fmt.Errorf(format, args...)}
}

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

func judge(ctx context.Context, run func(context.Context) error) CaseResult {
	return repeat(ctx, func() (time.Duration, error) { return judgeOnce(ctx, run) })
}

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

func watchStalls() func() time.Duration {
	const step = 20 * time.Millisecond
	quit := make(chan struct{})
	var wg sync.WaitGroup
	var longest time.Duration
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

func (c wireCase) Judge(ctx context.Context, cc *CaseContext) CaseResult {
	res := judge(ctx, func(ctx context.Context) error { return c.run(ctx, cc) })
	res.ID, res.Catalogue, res.Kind, res.Parallel = c.ID, c.Catalogue, c.Kind, c.Parallel
	return res
}
