package contract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

func init() {
	for _, route := range []string{"upstream", "tls"} {
		for form, client := range map[string]string{"open": "", "ended": " and has ended its sending"} {
			registerCoded(CodedCase{ID: "rule-held-head-slow-" + form + "-" + route, Catalogue: "FEAT-RULE-41", Parallel: true,
				Catches: "keeps a silent tunnel past T while the client reads the agreement slowly" + client,
				Run:     func(ctx context.Context, cc *CaseContext) error { return heldAgreementOn(ctx, cc, "slow-"+form, route) }})
		}
	}
	registerCoded(CodedCase{ID: "rule-agreement-large", Catalogue: "FEAT-RULE-19", Parallel: true,
		Catches: "drops lines from a large agreement that fits below 1 MiB",
		Run:     func(ctx context.Context, cc *CaseContext) error { return heldAgreement(ctx, cc, "large") }})
	registerCoded(CodedCase{ID: "rule-held-head-idle", Catalogue: "FEAT-RULE-41", Parallel: true,
		Catches: "takes the bytes of a held agreement for progress of the tunnel, so a silent tunnel lives longer than T",
		Run:     func(ctx context.Context, cc *CaseContext) error { return heldAgreement(ctx, cc, "idle") }})
	for _, mode := range []string{"resume", "abort", "clock", "reverse", "drain"} {
		id := "FEAT-RULE-19"
		if mode == "clock" {
			id = "FEAT-RULE-41"
		} else if mode == "reverse" || mode == "drain" {
			id = "FEAT-RULE-40"
		}
		registerCoded(CodedCase{ID: "rule-held-head-" + mode, Catalogue: id, Parallel: true,
			Catches: "loses the held part of an agreement or misjudges its write clock (" + mode + ")",
			Run:     func(ctx context.Context, cc *CaseContext) error { return heldAgreement(ctx, cc, mode) }})
	}
}

const headLines = 120
const precedingBody = 4 << 20
const lineSize = 8192
const headT = 3 * time.Second

const (
	headIdleT     = 4 * time.Second
	headIdlePause = 2500 * time.Millisecond
)

func headLine(i int) string { return fmt.Sprintf("%04d", i) + strings.Repeat("h", lineSize-4) }

// TCP queue counts bound how much data could have been passed on, independent of socket buffer sizes.
func heldAgreement(ctx context.Context, cc *CaseContext, mode string) error {
	return heldAgreementOn(ctx, cc, mode, "upstream")
}

func heldAgreementOn(ctx context.Context, cc *CaseContext, mode, route string) error {
	prime, slow, ended := mode != "large", strings.HasPrefix(mode, "slow-"), mode == "slow-ended"
	conf, flags, err := farLink(route)
	if err != nil {
		return err
	}
	ready := make(chan *ptConn, 1)
	var before time.Time
	srv, err := ptStartServer(conf, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		r, err := ReadRequest(br, true)
		if err == nil && r.Method == "GET" {
			if _, err := fmt.Fprintf(pc.conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", precedingBody); err != nil {
				return
			}
			if _, err := io.WriteString(pc.conn, strings.Repeat("p", precedingBody)); err != nil {
				return
			}
			r, err = ReadRequest(br, true)
		}
		if err != nil || r.Method != "CONNECT" {
			return
		}
		w := bufio.NewWriterSize(pc.conn, 64<<10)
		fmt.Fprint(w, "HTTP/1.1 200 OK\r\n")
		for i := range headLines {
			if _, err := fmt.Fprintf(w, "X-Sequence: %s\r\n", headLine(i)); err != nil {
				return
			}
		}
		before = time.Now()
		if _, err := w.WriteString("\r\n"); err != nil || w.Flush() != nil {
			return
		}
		ready <- pc
		<-pc.srv.closed
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	limit := "0"
	if mode == "clock" || slow {
		limit = headT.String()
	} else if mode == "idle" {
		limit = headIdleT.String()
	}
	p, err := cc.startProxy(ctx, cc.KDC, srv.Addr(), nil, append(flags, "-idle-timeout", limit)...)
	if err != nil {
		return err
	}
	defer p.Stop()
	var c net.Conn
	if prime {
		c, err = dialSmallWindow(ctx, p.Addr)
	} else {
		c, err = dialRuleProxy(ctx, p.Addr, 5*time.Second)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	if !prime {
		if err := c.(*net.TCPConn).SetReadBuffer(64 << 10); err != nil {
			return notMeasured("bound receive window: %w", err)
		}
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(c)
	left := 0
	if prime {
		if _, err := io.WriteString(c, testGET); err != nil {
			return err
		}
		code, fields, err := readResponseHeadInfo(br)
		n, ok, lenErr := contentLength(fields)
		if err != nil || code != 200 || !ok || lenErr != nil || n != precedingBody {
			return notMeasured("cannot bound preceding GET, status %d length %d: %v", code, n, err)
		}
		left = precedingBody
	}
	if _, err := io.WriteString(c, directConnectRequest("example.com:443")); err != nil {
		return err
	}
	if ended {
		if err := c.(*net.TCPConn).CloseWrite(); err != nil {
			return err
		}
	}
	var far *ptConn
	for left > 0 && far == nil {
		select {
		case far = <-ready:
		case <-time.After(4 * time.Millisecond):
			n, err := io.CopyN(io.Discard, br, int64(min(left, 32<<10)))
			if err != nil {
				return notMeasured("drain preceding GET: %w", err)
			}
			left -= int(n)
		}
	}
	if far == nil {
		if _, err := br.Peek(1); err != nil {
			return fmt.Errorf("no agreement: %w", err)
		}
		select {
		case far = <-ready:
		case <-time.After(2 * time.Second):
			return fmt.Errorf("answer before upstream sent its agreement")
		}
	}
	opened := time.Now()
	b := &blockedTunnel{name: "held agreement", taker: &tunnelEnd{conn: c, br: br}, here: c.LocalAddr().(*net.TCPAddr).Port, there: c.RemoteAddr().(*net.TCPAddr).Port, buffered: int64(br.Buffered() - left), passed: -1, moved: opened, still: opened, sampled: opened, quiet: mode != "clock", ended: ended}
	if left > 0 {
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		for left > 0 {
			if err := b.look(); err != nil {
				return err
			}
			if b.takerGone || b.passed >= lineSize {
				break
			}
			select {
			case <-ctx.Done():
				return notMeasured("drain preceding GET: %w", ctx.Err())
			case <-time.After(4 * time.Millisecond):
			}
			n, err := io.CopyN(io.Discard, br, int64(min(left, 16<<10)))
			if err != nil {
				return notMeasured("drain buffered GET: %w", err)
			}
			left -= int(n)
			b.buffered = int64(br.Buffered() - left)
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	if mode == "clock" || mode == "idle" || slow {
		b.reply = ptStartStream(far.conn)
	}
	if err := b.watch(ctx, func() bool { return time.Since(b.still) > 220*time.Millisecond }); err != nil {
		return err
	}
	held := b.passed >= lineSize && b.unacked > 0 && b.passed < int64(headLines*lineSize) && !b.takerGone
	if mode == "clock" || mode == "idle" || mode == "reverse" || mode == "drain" || slow {
		if !held {
			return notMeasured("no blocked agreement in TCP queues (%d passed, %d unacknowledged)", b.passed, b.unacked)
		}
		switch mode {
		case "slow-open", "slow-ended":
			return heldHeadSlow(ctx, b, before)
		case "idle":
			return heldHeadIdle(ctx, b, far.conn, left, before)
		case "reverse":
			const marker = "client-to-server"
			if _, err := io.WriteString(c, marker); err != nil {
				return err
			}
			_ = far.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			var got [len(marker)]byte
			if _, err := io.ReadFull(far.conn, got[:]); err != nil {
				return fmt.Errorf("reverse bytes behind blocked head: %w", err)
			}
			if string(got[:]) != marker {
				return errors.New("wrong reverse bytes behind blocked head")
			}
			if err := b.look(); err != nil {
				return err
			}
			if b.passed >= int64(headLines*lineSize) || b.takerGone {
				return notMeasured("agreement no longer blocked at receipt")
			}
			return nil
		case "drain":
			cut := time.Now()
			far.Reset()
			latest := time.Now().Add(ptF + ptTol)
			if err := b.watch(ctx, func() bool { return b.sampled.After(latest) }); err != nil {
				return err
			}
			if !b.takerGone || b.sampled.After(latest) {
				return fmt.Errorf("blocked agreement still open F+1s after far reset")
			}
			if b.takerFIN {
				return errors.New("FIN instead of reset after far abort")
			}
			if b.takerEnd.Before(cut.Add(ptF-ptTol)) && b.unacked > 0 {
				return fmt.Errorf("reset after %s with %d bytes unacknowledged", b.takerEnd.Sub(cut), b.unacked)
			}
			return nil
		default:
			return heldHeadClock(ctx, b)
		}
	}
	if mode == "abort" {
		far.Reset()
	}
	if _, err := io.CopyN(io.Discard, br, int64(left)); err != nil {
		return fmt.Errorf("lost preceding GET on %s: %w", mode, err)
	}
	m, err := ReadResponseFor(br, true, "CONNECT")
	if err != nil {
		if mode == "abort" && time.Since(b.looked) >= ptF-ptTol {
			return notMeasured("client may have missed the final drain: %w", err)
		}
		return fmt.Errorf("incomplete agreement on %s: %w", mode, err)
	}
	lines := m.Values("X-Sequence")
	if m.StatusCode != 200 || len(lines) != headLines {
		return fmt.Errorf("status %d with %d of %d X-Sequence lines", m.StatusCode, len(lines), headLines)
	}
	for i, v := range lines {
		if v != headLine(i) {
			return fmt.Errorf("changed X-Sequence line %d", i)
		}
	}
	if !held && mode != "large" {
		return notMeasured("the agreement may have fitted in the TCP queues")
	}
	return nil
}

func heldHeadClock(ctx context.Context, b *blockedTunnel) error {
	if err := b.watch(ctx, func() bool { return time.Since(b.still) >= 1500*time.Millisecond }); err != nil {
		return err
	}
	if b.takerGone {
		return fmt.Errorf("connection ended before T while writing the head")
	}
	before := b.passed
	start := time.Now()
	br := b.taker.br
	_ = b.taker.conn.SetReadDeadline(start.Add(900 * time.Millisecond))
	for b.passed < before+(48<<10) && !b.takerGone && time.Since(start) < 900*time.Millisecond {
		queued := br.Buffered()
		n, err := io.CopyN(io.Discard, br, 32<<10)
		if err != nil {
			return notMeasured("could not reopen window within T: %w", err)
		}
		b.buffered += n + int64(br.Buffered()-queued)
		time.Sleep(4 * time.Millisecond)
		if err := b.look(); err != nil {
			return err
		}
	}
	if err := b.watch(ctx, func() bool {
		return b.passed > before && time.Since(b.still) > 200*time.Millisecond || time.Since(start) > time.Second
	}); err != nil {
		return err
	}
	if b.passed <= before || b.passed >= headLines*lineSize || b.unacked == 0 {
		return notMeasured("cannot prove renewed head progress followed by a blocked write (%d to %d, %d unacknowledged, %d buffered)", before, b.passed, b.unacked, b.buffered)
	}
	if err := b.watch(ctx, b.over(headT)); err != nil {
		return err
	}
	return errors.Join(b.judgeCut(headT), b.judgeGiverReset(headT), b.judgeTakerReset(headT))
}

func heldHeadIdle(ctx context.Context, b *blockedTunnel, far net.Conn, left int, before time.Time) error {
	after := b.looked
	early, late := before.Add(headIdleT-ptTol), after.Add(headIdleT+ptTol)
	if err := b.watch(ctx, func() bool { return time.Since(after) >= headIdlePause }); err != nil {
		return err
	}
	if b.takerGone {
		return fmt.Errorf("the tunnel ended %s after the commit while the agreement was held, with T=%s", b.takerEnd.Sub(before).Round(time.Millisecond), headIdleT)
	}
	if b.passed >= headLines*lineSize {
		return notMeasured("the whole agreement was passed on before the client read")
	}
	conn, br := b.taker.conn, b.taker.br
	_ = conn.SetReadDeadline(late.Add(2 * ptTol))
	_, err := io.CopyN(io.Discard, br, int64(left))
	lines := 0
	if err == nil {
		var m *Message
		if m, err = ReadResponseFor(br, true, "CONNECT"); err == nil {
			lines = len(m.Values("X-Sequence"))
		}
	}
	read := time.Now()
	switch {
	case err != nil && read.After(early):
		return notMeasured("the client did not get the agreement in time before T: %w", err)
	case err != nil:
		return fmt.Errorf("the agreement broke off %s after the commit, with T=%s: %w", read.Sub(before).Round(time.Millisecond), headIdleT, err)
	case lines != headLines:
		return fmt.Errorf("the agreement has %d of %d X-Sequence lines", lines, headLines)
	}

	client := ptStartStream(br)
	select {
	case <-client.done:
	case <-b.reply.done:
	case <-ctx.Done():
		return notMeasured("wait for T: %w", ctx.Err())
	case <-time.After(time.Until(late)):
	}
	for name, s := range map[string]*ptReadStream{"client": client, "far side": b.reply} {
		data, _, over := s.Snapshot()
		if len(data) > 0 {
			return fmt.Errorf("the %s got %s, which nobody sent", name, rawSnippet(data, 64))
		}
		if over && s.at.Before(early) {
			return fmt.Errorf("the silent tunnel ended %s after the commit, with T=%s", s.at.Sub(before).Round(time.Millisecond), headIdleT)
		}
	}
	probed := time.Now()
	if _, err := io.WriteString(far, "late"); err != nil {
		return nil
	}
	if data, _ := client.WaitLen(1, ptTol); len(data) > 0 {
		return fmt.Errorf("the silent tunnel still passed bytes on %s after the commit, with T=%s: the client read the agreement %s after the commit, and that is no progress",
			probed.Sub(after).Round(time.Millisecond), headIdleT, read.Sub(after).Round(time.Millisecond))
	}
	return nil
}

// The client takes a little all the time, so the write clock never reaches T and only the idle clock can end the tunnel.
func heldHeadSlow(ctx context.Context, b *blockedTunnel, before time.Time) error {
	const total = headLines * lineSize
	after := b.looked
	early, late, latest := before.Add(headT-ptTol), after.Add(headT+ptTol), after.Add(headT+ptF+ptTol)
	start, rest, read, most := time.Now(), total-b.passed, int64(0), b.passed
	span := late.Add(3 * ptTol / 2).Sub(start)
	for !b.takerGone && time.Now().Before(latest.Add(300*time.Millisecond)) {
		if ctx.Err() != nil {
			return notMeasured("a client that reads slowly: %w", ctx.Err())
		}
		if due := int64(float64(rest) * float64(time.Since(start)) / float64(span)); read < due {
			read += b.take(int(due - read))
		}
		if err := b.look(); err != nil {
			return err
		}
		if b.passed > most && b.moved.After(late) {
			return fmt.Errorf("the client still got bytes of the agreement %s after the commit, with T=%s and no other traffic", b.moved.Sub(after).Round(time.Millisecond), headT)
		}
		most = max(most, b.passed)
		time.Sleep(10 * time.Millisecond)
	}
	switch {
	case !b.takerGone:
		return fmt.Errorf("the silent tunnel was still open %s after the commit, with T=%s", b.sampled.Sub(after).Round(time.Millisecond), headT)
	case b.takerFIN:
		return errors.New("the client saw an ordinary end instead of a reset")
	case b.takerEnd.Before(early):
		return fmt.Errorf("the tunnel ended %s after the commit, with T=%s", b.takerEnd.Sub(before).Round(time.Millisecond), headT)
	case b.sampled.After(latest):
		return fmt.Errorf("the client was reset %s after the commit, want T+F+1s at the latest", b.sampled.Sub(after).Round(time.Millisecond))
	case most >= total:
		return notMeasured("the whole agreement was passed on before T")
	case b.ended:
		return nil // The far side has read an ordinary end, and so it may not see the reset.
	}
	_, err, at, timedOut := b.reply.Wait(time.Until(latest.Add(ptTol)))
	if timedOut || at.After(latest) || !ptIsReset(err) {
		return fmt.Errorf("the far side was not reset within T+F+1s after the commit: %w", err)
	}
	return nil
}
