package contract

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
)

func init() {
	for _, c := range []CodedCase{
		{ID: "rule-breaker-fifo-refresh", Catalogue: "FEAT-RULE-32", Catches: "waits for a password read before forwarding with a usable ticket", Run: func(ctx context.Context, cc *CaseContext) error { return dueTicket(ctx, cc, true) }},
		{ID: "rule-breaker-fifo-deadline", Catalogue: "FEAT-RULE-30", Catches: "a blocked file read leaves a credential request waiting past L", Run: func(ctx context.Context, cc *CaseContext) error { return expiredFIFO(ctx, cc, false) }},
		{ID: "rule-breaker-fifo-stop", Catalogue: "FEAT-RULE-7", Catches: "a blocked file read prevents shutdown at D", Run: func(ctx context.Context, cc *CaseContext) error { return expiredFIFO(ctx, cc, true) }},
	} {
		c.Parallel = true
		registerCoded(c)
	}
}

// Only the proxy opens the pipe. Swap it in after a successful login,
// so a startup check for a regular password file remains legal.
func (b *breakerTrial) installFIFO() error {
	path := b.k.PasswordFile
	if err := syscall.Mkfifo(path+".pipe", 0600); err != nil {
		return notMeasured("create pipe: %w", err)
	}
	if err := os.Rename(path+".pipe", path); err != nil {
		return notMeasured("replace password file: %w", err)
	}
	return nil
}

func (b *breakerTrial) forwardWithFIFO() error {
	start := time.Now()
	m, end, err := promiseRequest(b.p.Addr, testGET, 3*time.Second)
	if err != nil {
		return fmt.Errorf("held service ticket while file blocked: %w", err)
	}
	if err := breakerSuccess(m, b.up, 2, "held service ticket while file blocked"); err != nil {
		return err
	}
	if end.Sub(start) > time.Second {
		return fmt.Errorf("held ticket waited %s, want forwarding within 1s", end.Sub(start))
	}
	book := newTokenBook(b.k)
	for _, req := range b.up.Requests() {
		if _, err := book.read(req.Joined("Proxy-Authorization"), "GET"); err != nil {
			return err
		}
	}
	return nil
}

func expiredFIFO(ctx context.Context, cc *CaseContext, stop bool) error {
	b, err := newBreakerTrial(ctx, 4*time.Second)
	if err != nil {
		return err
	}
	defer b.close()
	if err := b.start(ctx, cc, "-drain-timeout", "2s"); err != nil {
		return err
	}
	if err := b.get("prime service ticket", true); err != nil {
		return err
	}
	if err := b.installFIFO(); err != nil {
		return err
	}
	if err := sleepCtx(ctx, 5250*time.Millisecond); err != nil {
		return err
	}
	if stop {
		c, err := dialRuleProxy(ctx, b.p.Addr, 5*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		if _, err := io.WriteString(c, directConnectRequest("example.com:443")); err != nil {
			return err
		}
		if err := sleepCtx(ctx, 1250*time.Millisecond); err != nil {
			return err
		}
		if err := b.p.Signal(syscall.SIGTERM); err != nil {
			return err
		}
		if code, err := b.p.Wait(2*time.Second + ptTol); err != nil {
			return fmt.Errorf("SIGTERM with blocked file (D=2s): exit %d: %w", code, err)
		}
		return nil
	}
	start := time.Now()
	m, end, err := promiseRequest(b.p.Addr, testGET, promiseAttemptTimeout)
	if err != nil {
		return fmt.Errorf("credential request with blocked file: %w", err)
	}
	if end.Sub(start) > libraryAttemptLimit+libraryAttemptTolerance {
		return fmt.Errorf("credential request with blocked file waited %s, past L", end.Sub(start))
	}
	if len(b.up.Requests()) != 1 {
		return errors.New("forwarded after ticket expiry without a login")
	}
	return cc.refused(m, "unreadable password after ticket expiry", 500, 0, "")
}
