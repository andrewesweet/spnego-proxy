package contract

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

func init() {
	for _, route := range []string{"direct", "upstream", "tls"} {
		registerCoded(CodedCase{ID: "rule-cut-other-clock-" + route, Catalogue: "FEAT-RULE-41", Parallel: true,
			Catches: "lets a write to one side outlive the cut by the clock of the other, because that write has a later deadline of its own",
			Run: func(ctx context.Context, cc *CaseContext) error {
				return together(map[string]func() error{
					"slow client":   func() error { return cutByOtherClock(ctx, cc, route, false) },
					"slow far side": func() error { return cutByOtherClock(ctx, cc, route, true) },
				})
			}})
		registerCoded(CodedCase{ID: "rule-cut-abort-slow-" + route, Catalogue: "FEAT-RULE-40", Parallel: true,
			Catches: "gives a side that takes a little after the abort of the other side longer than F",
			Run: func(ctx context.Context, cc *CaseContext) error {
				runs := map[string]func() error{}
				for _, T := range []time.Duration{0, time.Minute} {
					runs[fmt.Sprintf("slow client, T=%s", T)] = func() error { return abortBesideSlow(ctx, cc, route, T, false) }
					runs[fmt.Sprintf("slow far side, T=%s", T)] = func() error { return abortBesideSlow(ctx, cc, route, T, true) }
				}
				return together(runs)
			}})
	}
}

func farLink(route string) (*tls.Config, []string, error) {
	if route != "tls" {
		return nil, nil, nil
	}
	fx, err := newTLSFixtures()
	if err != nil {
		return nil, nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{fx.goodCert}, MinVersion: tls.VersionTLS13}, []string{"-upstream-tls", "-upstream-ca", fx.caFile}, nil
}

// onSmallWindow opens a tunnel between two ends that take little when they do not read.
func onSmallWindow(ctx context.Context, cc *CaseContext, route string, T time.Duration, judge func(opened time.Time, client, far *tunnelEnd) error) error {
	conf, flags, err := farLink(route)
	if err != nil {
		return err
	}
	ready := make(chan *tunnelEnd, 1)
	srv, err := ptStartServer(conf, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		if route != "direct" {
			if _, err := ReadRequest(br, true); err != nil {
				return
			}
			if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
				return
			}
		}
		_ = pc.raw.SetReadBuffer(256 << 10) // With less, segments of 64 KiB make the window crawl.
		ready <- &tunnelEnd{conn: pc.conn, br: br, accepted: true}
		<-pc.srv.closed
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	target := "example.com:443"
	ports := "443"
	if route == "direct" {
		target = srv.Addr()
		_, ports, _ = net.SplitHostPort(target)
		flags = append(flags, "-noproxy", "*")
	}
	p, err := cc.startProxy(ctx, cc.KDC, srv.Addr(), nil, append(flags, "-connect-ports", ports, "-idle-timeout", T.String())...)
	if err != nil {
		return err
	}
	defer p.Stop()
	c, err := dialSmallWindow(ctx, p.Addr)
	if err != nil {
		return err
	}
	defer c.Close()
	resp, br, err := ptOpenTunnel(c, target)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT %s: want 200, got %d", target, resp.StatusCode)
	}
	opened := time.Now()
	_ = c.SetDeadline(time.Time{})
	select {
	case far := <-ready:
		return judge(opened, &tunnelEnd{conn: c, br: br}, far)
	case <-time.After(3 * time.Second):
		return errors.New("the client got a 200, but the far side got no tunnel")
	}
}

// bytesOnly reads the bytes of the transport, so that TLS records do not disturb the count.
func (e *tunnelEnd) bytesOnly() *tunnelEnd {
	conn := e.transport()
	if conn == e.conn {
		return e
	}
	return &tunnelEnd{conn: conn, br: bufio.NewReader(conn), accepted: e.accepted}
}

func watched(name string, opened time.Time, taker *tunnelEnd) (*blockedTunnel, error) {
	here, ok1 := taker.conn.LocalAddr().(*net.TCPAddr)
	there, ok2 := taker.conn.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return nil, notMeasured("%s: no TCP connection", name)
	}
	return &blockedTunnel{name: name, taker: taker, here: here.Port, there: there.Port, buffered: int64(taker.br.Buffered()),
		passed: -1, moved: opened, still: opened, sampled: opened, quiet: true}, nil
}

// One side reads nothing, so the write clock of its direction cuts the tunnel. The other side is slow: it reads until
// shortly before that, with a pause near the end. So a write that has waited goes on just before the cut, and the last byte
// for the slow side is much younger than T.
func cutByOtherClock(ctx context.Context, cc *CaseContext, route string, farIsSlow bool) error {
	var err error
	for range 3 {
		if err = cutOnceByOtherClock(ctx, cc, route, farIsSlow); !isNotMeasured(err) {
			break
		}
	}
	return err
}

func cutOnceByOtherClock(ctx context.Context, cc *CaseContext, route string, farIsSlow bool) error {
	const T = blockedT
	return onSmallWindow(ctx, cc, route, T, func(opened time.Time, client, far *tunnelEnd) error {
		names, silentEnd, slowEnd := [2]string{"the silent far side", "the slow client"}, far, client
		if farIsSlow {
			names, silentEnd, slowEnd = [2]string{"the silent client", "the slow far side"}, client, far
		}
		silent, err := watched(names[0], opened, silentEnd.bytesOnly())
		if err != nil {
			return err
		}
		slow, err := watched(names[1], opened, slowEnd.bytesOnly())
		if err != nil {
			return err
		}
		for _, w := range []net.Conn{client.conn, far.conn} {
			go func() {
				for chunk := bytes.Repeat([]byte("0123456789abcdef"), 4<<10); ; {
					if _, err := w.Write(chunk); err != nil {
						return
					}
				}
			}()
		}
		look := func() error {
			if ctx.Err() != nil {
				return notMeasured("%w", ctx.Err())
			}
			return errors.Join(silent.look(), slow.look())
		}
		gone := func() bool { return silent.takerGone || slow.takerGone }
		stop := func() time.Time { return silent.still.Add(T - 200*time.Millisecond) }
		for held := int64(-1); !gone() && time.Now().Before(stop()); {
			switch left := time.Until(stop()); {
			case left > 500*time.Millisecond:
				slow.take(64 << 10)
			case left > 100*time.Millisecond:
				held = slow.passed
			case slow.passed == held: // No more than that, so that the proxy still holds bytes at the cut.
				slow.take(16 << 10)
			}
			if err := look(); err != nil {
				return err
			}
			time.Sleep(2 * time.Millisecond)
		}
		early, still := silent.moved.Add(T-ptTol), silent.still
		for !gone() && time.Now().Before(silent.still.Add(T+ptTol+200*time.Millisecond)) {
			if err := look(); err != nil {
				return err
			}
			time.Sleep(10 * time.Millisecond)
		}
		if silent.still != still {
			// A window probe of the kernel can bring the silent side a few more bytes, about 3 s after the others.
			return notMeasured("%s: it got more bytes after the slow side had stopped", silent.name)
		}
		for _, b := range []*blockedTunnel{silent, slow} {
			if b.takerGone && b.takerEnd.Before(early) {
				return fmt.Errorf("%s: its connection ended %s after the last byte for the silent side, with T=%s", b.name, b.takerEnd.Sub(silent.moved).Round(time.Millisecond), T)
			}
		}
		if silent.passed <= 0 || (!silent.takerGone && silent.unacked == 0) {
			return notMeasured("%s: no blocked write (%d bytes passed on)", silent.name, silent.passed)
		}
		if !slow.takerGone && slow.still.Before(silent.still.Add(ptTol/2)) {
			return notMeasured("%s: nothing was passed on to it after the silent side had stopped", slow.name)
		}
		room, before := time.Now(), slow.passed
		latest := silent.still.Add(T + ptF + ptTol)
		for !(silent.takerGone && slow.takerGone) && time.Now().Before(latest.Add(300*time.Millisecond)) {
			if !slow.takerGone {
				slow.take(256 << 10)
			}
			if err := look(); err != nil {
				return err
			}
			if slow.passed > before {
				return fmt.Errorf("room that came %s after the last byte for the silent side brought %s %d more bytes, with T=%s", room.Sub(silent.still).Round(time.Millisecond), slow.name, slow.passed-before, T)
			}
			time.Sleep(2 * time.Millisecond)
		}
		for _, b := range []*blockedTunnel{silent, slow} {
			switch {
			case !b.takerGone || b.sampled.After(latest):
				return fmt.Errorf("%s: its connection was not reset within T+F+1s after the last byte for the silent side", b.name)
			case b.takerFIN:
				return fmt.Errorf("%s: it saw an ordinary end instead of a reset", b.name)
			}
		}
		return nil
	})
}

// The slow side takes a little three seconds after the abort, and nothing more. That may not start F again.
func abortBesideSlow(ctx context.Context, cc *CaseContext, route string, T time.Duration, farIsSlow bool) error {
	const pause = 3 * time.Second
	return onSmallWindow(ctx, cc, route, T, func(opened time.Time, client, far *tunnelEnd) error {
		name, slow, other := "the slow client", client, far
		if farIsSlow {
			name, slow, other = "the slow far side", far.bytesOnly(), client
		}
		b, err := block(name, opened, slow, other)
		if err != nil {
			return err
		}
		b.quiet = true
		if err := b.waitHeld(ctx); err != nil {
			return err
		}
		b.take(64 << 10) // A write that has waited goes on just before the abort.
		time.Sleep(20 * time.Millisecond)
		at, err := time.Now(), b.look()
		closeRuleReset(b.giver.transport())
		if err != nil {
			return err
		}
		last, before := at.Add(ptF+ptTol), b.passed
		b.still = at
		if err := b.watch(ctx, func() bool { return time.Since(at) > pause }); err != nil {
			return err
		}
		if b.takerGone && b.unacked > 0 {
			return fmt.Errorf("%s: it was reset %s after the abort, before F was over, and %d bytes were not acknowledged", b.name, b.takerEnd.Sub(at).Round(time.Millisecond), b.unacked)
		}
		for !b.takerGone && b.passed <= before && time.Now().Before(at.Add(ptF-ptTol/2)) {
			b.take(16 << 10)
			if err := b.look(); err != nil {
				return err
			}
			time.Sleep(time.Millisecond)
		}
		if err := b.watch(ctx, func() bool { return b.sampled.After(last.Add(300 * time.Millisecond)) }); err != nil {
			return err
		}
		switch {
		case !b.takerGone || b.sampled.After(last):
			return fmt.Errorf("%s: it took %d bytes after the other side aborted, and was not reset within F+1s after the abort", b.name, b.passed-before)
		case b.takerFIN:
			return fmt.Errorf("%s: it saw an ordinary end after the other side aborted", b.name)
		}
		return nil
	})
}
