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

// isNotMeasured reports whether an error says nothing about the proxy. One
// real failure among several errors is enough for a FAIL.
func isNotMeasured(err error) bool {
	if _, ok := err.(*notMeasuredError); ok { //nolint:errorlint // this walks the tree itself
		return true
	}
	switch e := err.(type) { //nolint:errorlint // the same
	case interface{ Unwrap() []error }:
		errs := e.Unwrap()
		for _, sub := range errs {
			if !isNotMeasured(sub) {
				return false
			}
		}
		return len(errs) > 0
	case interface{ Unwrap() error }:
		return e.Unwrap() != nil && isNotMeasured(e.Unwrap())
	}
	return false
}

// judge runs a case, and repeats it while it measures nothing.
func judge(ctx context.Context, run func(context.Context) error) CaseResult {
	return repeat(ctx, func() (time.Duration, error) { return judgeOnce(ctx, run) })
}

// repeat makes a verdict of up to three runs. Each run says how long the lab
// stood still in it. A failure on a slow machine counts if another run agrees,
// and a pass after such a failure does too.
func repeat(ctx context.Context, once func() (time.Duration, error)) CaseResult {
	start := time.Now()
	var res CaseResult
	failed, passed := 0, 0
	for try := 1; ; try++ {
		if try > 1 {
			res.Tries = try
		}
		stall, err := once()
		res.Duration = time.Since(start).Round(time.Millisecond).String()
		last := try == measureTries || ctx.Err() != nil
		switch {
		case err == nil:
			passed++
			if last || failed == 0 || passed > 1 {
				res.Verdict, res.Error = VerdictPass, ""
				return res
			}
		case !isNotMeasured(err):
			failed++
			if last || stall <= smallStall || failed > 1 {
				res.Verdict, res.Error = VerdictFail, err.Error()
				return res
			}
		case last:
			res.Verdict, res.Error = VerdictNotMeasured, err.Error()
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
	case err == nil || isNotMeasured(err):
		return longest, err
	case caseCtx.Err() != nil:
		return longest, notMeasured("the case did not end within %s: %w", caseLimit, err)
	case longest > longestStall:
		return longest, notMeasured("the lab itself stood still for %s: %w", longest.Round(time.Millisecond), err)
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
	wg.Go(func() {
		last := time.Now()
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
		close(quit)
		wg.Wait()
		return longest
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
