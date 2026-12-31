package contract

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

const (
	busyTunnels = 600
	busyBytes   = 48 << 10

	busyTol = 3 * time.Second
)

func busyShare(least int) (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, notMeasured("a loopback connection: %w", err)
	}
	defer ln.Close()
	from, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return 0, notMeasured("a loopback connection: %w", err)
	}
	defer from.Close()
	to, err := ln.Accept()
	if err != nil {
		return 0, notMeasured("a loopback connection: %w", err)
	}
	defer to.Close()
	const transfers = 100
	buf, best := make([]byte, busyBytes), time.Duration(math.MaxInt64)
	for range 10 {
		start := time.Now()
		for range transfers {
			if _, err := from.Write(buf); err != nil {
				return 0, notMeasured("a loopback connection: %w", err)
			}
			if _, err := io.ReadFull(to, buf); err != nil {
				return 0, notMeasured("a loopback connection: %w", err)
			}
		}
		best = min(best, time.Since(start)/transfers)
	}
	return max(least, int(best*busyTunnels*2*7/10/time.Millisecond)), nil
}

type busyPair struct {
	busy, calm *tunnelRig
	ends       []net.Conn
	quit       chan struct{}
	traffic    sync.WaitGroup
	kdc        *env.KDC
}

func (b *busyPair) close() {
	close(b.quit)
	b.traffic.Wait()
	for _, c := range b.ends {
		_ = c.Close()
	}
	for _, rig := range []*tunnelRig{b.busy, b.calm} {
		if rig != nil {
			rig.close()
		}
	}
	_ = b.kdc.Stop()
}

func startBusyPair(ctx context.Context, cc *CaseContext, least int, flags ...string) (*busyPair, error) {
	b := &busyPair{quit: make(chan struct{})}
	share, err := busyShare(least)
	if err != nil {
		return nil, err
	}
	slow := *cc
	slow.cpuQuota = share
	if b.kdc, err = startFreshKDC(ctx); err != nil {
		return nil, err
	}
	flags = append([]string{"-connect-ports", "443", "-max-conns", "4096"}, flags...)
	for _, rig := range []**tunnelRig{&b.busy, &b.calm} {
		if *rig, err = newTunnelRig(); err != nil {
			break
		}
		if (*rig).p, err = slow.startProxy(ctx, b.kdc, (*rig).srv.Addr(), nil, flags...); err != nil {
			break
		}
	}
	if err == nil {
		err = b.load(ctx)
	}
	if err != nil {
		b.close()
		return nil, err
	}
	return b, nil
}

func (b *busyPair) load(ctx context.Context) error {
	tunnels, err := b.busy.openMany(ctx, busyTunnels)
	if err != nil {
		return err
	}
	var shares [2][]*busyTunnel
	for i, t := range tunnels {
		busy := &busyTunnel{}
		for side, c := range []net.Conn{t.client.conn, t.far.conn} {
			b.ends = append(b.ends, c)
			_ = c.SetDeadline(time.Time{})
			if busy.ends[side], err = c.(*net.TCPConn).SyscallConn(); err != nil {
				return notMeasured("a socket of a busy tunnel: %w", err)
			}
		}
		shares[i%len(shares)] = append(shares[i%len(shares)], busy)
	}
	for _, share := range shares {
		b.traffic.Go(func() { b.pester(share) })
	}
	return sleepCtx(ctx, 200*time.Millisecond)
}

type busyTunnel struct {
	ends  [2]syscall.RawConn
	onWay [2]int
}

func (b *busyPair) pester(tunnels []*busyTunnel) {
	chunk, trash := make([]byte, busyBytes), make([]byte, 2*busyBytes)
	for {
		for _, t := range tunnels {
			select {
			case <-b.quit:
				return
			default:
			}
			for side, end := range t.ends {
				_ = end.Write(func(fd uintptr) bool {
					if n, _, _ := syscall.Recvfrom(int(fd), trash, syscall.MSG_TRUNC); n > 0 {
						t.onWay[1-side] -= n
					}
					if room := busyBytes - t.onWay[side]; room > 0 {
						if n, _ := syscall.Write(int(fd), chunk[:room]); n > 0 {
							t.onWay[side] += n
						}
					}
					return true
				})
			}
		}
	}
}

func runPtRuleTunnel16Busy(ctx context.Context, cc *CaseContext) error {
	const T = 2 * time.Second
	b, err := startBusyPair(ctx, cc, 5, "-idle-timeout", T.String())
	if err != nil {
		return err
	}
	defer b.close()

	const quiet = 12
	calm, busy := make([]time.Duration, quiet), make([]error, quiet)
	calmErrs := make([]error, quiet)
	var wg sync.WaitGroup
	for i := range quiet {
		wg.Go(func() {
			if sleepCtx(ctx, time.Duration(i)*80*time.Millisecond) != nil {
				return
			}
			name := fmt.Sprintf("quiet%d.test:443", i)
			var both sync.WaitGroup
			var opened *tunnel
			both.Go(func() { opened, busy[i] = b.busy.open(ctx, name) })
			t, err := b.calm.open(ctx, name)
			if err != nil {
				calmErrs[i] = err
			} else {
				calm[i], calmErrs[i] = quietEnd(t, T+ptF+ptTol)
			}
			both.Wait()
			if busy[i] != nil || calmErrs[i] != nil {
				return
			}
			limit := T + busyTol
			if calm[i] > T+ptTol {
				limit += ptF
			}
			took, err := quietEnd(opened, limit)
			switch {
			case err != nil:
				busy[i] = fmt.Errorf("with %d busy tunnels beside it: %w", busyTunnels, err)
			case took < T-ptTol:
				busy[i] = fmt.Errorf("with %d busy tunnels beside it a quiet one was cut %s after the upstream's 200, with T=%s", busyTunnels, took, T)
			}
		})
	}
	wg.Wait()
	if err := errors.Join(calmErrs...); err != nil {
		return notMeasured("the proxy without busy tunnels: %w", err)
	}
	return errors.Join(append(busy, b.busy.srv.verdict())...)
}

func quietEnd(t *tunnel, limit time.Duration) (time.Duration, error) {
	defer t.client.conn.Close()
	for _, side := range []struct {
		name string
		end  *tunnelEnd
	}{{"client", t.client}, {"far side", t.far}} {
		_ = side.end.conn.SetReadDeadline(t.opened.Add(limit))
		switch _, err := side.end.br.ReadByte(); {
		case err == nil:
			return 0, wireFailure("the %s of a silent tunnel received a byte", side.name)
		case isRuleTimeout(err):
			return 0, fmt.Errorf("a silent tunnel is still open at the %s %s after its start", side.name, limit)
		case errors.Is(err, io.EOF):
			return 0, fmt.Errorf("the %s of a silent tunnel saw an ordinary end instead of a reset", side.name)
		case !ptIsReset(err):
			return 0, fmt.Errorf("the %s of a silent tunnel ended with %w, want a reset", side.name, err)
		}
	}
	return time.Since(t.far.answered).Round(time.Millisecond), nil
}

func runPtRuleTunnel17Busy(ctx context.Context, cc *CaseContext) error {
	const D = 2 * time.Second
	b, err := startBusyPair(ctx, cc, 10, "-drain-timeout", D.String())
	if err != nil {
		return err
	}
	defer b.close()
	quiet, err := b.calm.open(ctx, "quiet.test:443")
	if err != nil {
		return err
	}
	defer quiet.client.conn.Close()
	var calmErr error
	var wg sync.WaitGroup
	wg.Go(func() { calmErr = endsAt(b.calm.p, D, ptTol) })
	busyErr := endsAt(b.busy.p, D, busyTol)
	wg.Wait()
	switch {
	case calmErr != nil:
		return notMeasured("the proxy without busy tunnels: %w", calmErr)
	case busyErr != nil:
		return fmt.Errorf("with %d busy tunnels: %w", busyTunnels, busyErr)
	}
	return nil
}

func endsAt(p *env.Proxy, D, tolerance time.Duration) error {
	at := time.Now()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("signal: %w", err)
	}
	code, err := p.Wait(D + tolerance)
	took := time.Since(at).Round(time.Millisecond)
	switch {
	case err != nil && code == -1:
		return fmt.Errorf("the process still runs %s after the signal, with D=%s", took, D)
	case code != 0:
		return fmt.Errorf("exit code at D: want 0, got %d", code)
	case took < D-ptTol:
		return fmt.Errorf("the process ended %s after the signal with open tunnels, with D=%s", took, D)
	}
	return nil
}

func init() {
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-16-busy", Catalogue: "FEAT-RULE-41",
		Catches: "looks at the idle clocks only when no socket is ready, so a silent tunnel stays open as long as others are busy",
		Run:     runPtRuleTunnel16Busy,
	})
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-17-busy", Catalogue: "FEAT-RULE-42",
		Catches: "sees the end of the drain time only when no socket is ready, so busy tunnels outlive D",
		Run:     runPtRuleTunnel17Busy,
	})
}
