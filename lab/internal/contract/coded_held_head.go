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

const headLines = 120 // below HTTP-17 including field names
const precedingBody = 4 << 20
const lineSize = 8192
const headT = 3 * time.Second

// The pause is longer than the tolerance and shorter than T by more than it.
const (
	headIdleT     = 4 * time.Second
	headIdlePause = 2500 * time.Millisecond
)

func headLine(i int) string { return fmt.Sprintf("%04d", i) + strings.Repeat("h", lineSize-4) }

// Back up the agreement itself, before there is any tunnel payload.
// A first byte at the client proves commit. The TCP queues bound how
// much could have been passed on, independently of socket buffer sizes.
func heldAgreement(ctx context.Context, cc *CaseContext, mode string) error {
	prime := mode != "large"
	ready := make(chan *ptConn, 1)
	var before time.Time // the commit comes after this; valid after ready
	srv, err := ptStartServer(nil, func(pc *ptConn) {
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
	if mode == "clock" {
		limit = headT.String()
	} else if mode == "idle" {
		limit = headIdleT.String()
	}
	p, err := cc.startProxy(ctx, cc.KDC, srv.Addr(), nil, "-idle-timeout", limit)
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
		// Leave part of a completed, length-delimited GET in the send
		// queue. A small receive window alone may still allow several
		// MiB to be passed to the kernel.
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
	b := &blockedTunnel{name: "held agreement", taker: &tunnelEnd{conn: c, br: br}, here: c.LocalAddr().(*net.TCPAddr).Port, there: c.RemoteAddr().(*net.TCPAddr).Port, buffered: int64(br.Buffered() - left), passed: -1, moved: opened, still: opened, sampled: opened, quiet: mode != "clock"}
	// ready only says the server finished writing. The proxy may still
	// hold the tail of the GET in user space. Open the window a little at
	// a time until a line of the agreement has entered TCP. Never read
	// past the GET, even if the proxy has yet to pass on any of the head.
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
	if mode == "clock" || mode == "idle" {
		b.reply = ptStartStream(far.conn)
	}
	if err := b.watch(ctx, func() bool { return time.Since(b.still) > 220*time.Millisecond }); err != nil {
		return err
	}
	held := b.passed >= lineSize && b.unacked > 0 && b.passed < int64(headLines*lineSize) && !b.takerGone
	if mode == "clock" || mode == "idle" || mode == "reverse" || mode == "drain" {
		if !held {
			return notMeasured("no blocked agreement in TCP queues (%d passed, %d unacknowledged)", b.passed, b.unacked)
		}
		switch mode {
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

// Let the proxy pass on another part of the head before T. Only that
// direction's write clock should restart. Reverse traffic keeps the
// tunnel active until the new deadline.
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
	// The remaining GET can occupy most of the send queue. Give TCP
	// room in steps. Aim for more than one 32 KiB step to distinguish
	// a fresh burst from a small fluctuation in queue samples.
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

// heldHeadIdle lets the client read the held agreement long after the commit.
// The commit lies between before and the last look. left is what remains of the
// preceding GET. A proxy may keep both connections up to F after T, so only a
// byte sent after T shows whether the tunnel is still open.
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
