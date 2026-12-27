package contract

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

func init() {
	registerCoded(CodedCase{ID: "rule-refusal-blocked", Catalogue: "FEAT-RULE-5", Parallel: true,
		Catches: "does not give a blocked refusal a fresh F after progress or ends a cut close-delimited body with FIN", Run: blockedRefusal})
}

// TUNNEL-9 and 12. The upstream leaves a refusal open. A long body
// fills the client path. Open the window again well before F, then
// observe the next stop. Only progress towards the client restarts F.
func blockedRefusal(ctx context.Context, cc *CaseContext) error {
	const offered = 16 << 20
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		if _, err := ReadRequest(bufio.NewReader(pc.conn), true); err != nil {
			return
		}
		if _, err := io.WriteString(pc.conn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"); err != nil {
			return
		}
		block := strings.Repeat("r", 32<<10)
		for i := 0; i < offered; i += len(block) {
			if _, err := io.WriteString(pc.conn, block); err != nil {
				return
			}
		}
		<-pc.srv.closed
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, cc.KDC, srv.Addr(), nil, "-response-timeout", "0")
	if err != nil {
		return err
	}
	defer p.Stop()
	c, err := dialSmallWindow(ctx, p.Addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err = io.WriteString(c, directConnectRequest("example.com:443")); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	code, fields, err := readResponseHeadInfo(br)
	if err != nil || code != 403 {
		return fmt.Errorf("want 403 before block, got %d: %v", code, err)
	}
	if _, ok, _ := contentLength(fields); ok {
		return notMeasured("client refusal is not close-delimited")
	}
	now := time.Now()
	b := &blockedTunnel{name: "blocked refusal", taker: &tunnelEnd{conn: c, br: br}, here: c.LocalAddr().(*net.TCPAddr).Port, there: c.RemoteAddr().(*net.TCPAddr).Port, buffered: int64(br.Buffered()), passed: -1, quiet: true, moved: now, still: now, sampled: now}
	if err = b.watch(ctx, func() bool { return time.Since(b.still) > 2400*time.Millisecond }); err != nil {
		return err
	}
	if b.takerGone {
		return errors.New("refusal ended before F")
	}
	if b.passed < 1 || b.passed >= offered || b.unacked == 0 {
		return notMeasured("no initial blocked refusal")
	}
	var prefix bytes.Buffer
	before := b.passed
	start := time.Now()
	_ = c.SetReadDeadline(start.Add(time.Second))
	// Leave ample room for another stalled write, even with a large TCP send queue.
	old := br.Buffered()
	n, err := io.CopyN(&prefix, br, 2<<20)
	if err != nil {
		return notMeasured("could not reopen refusal window: %w", err)
	}
	b.buffered += n + int64(br.Buffered()-old)
	if err = b.watch(ctx, func() bool {
		return b.passed > before && time.Since(b.still) > 300*time.Millisecond || time.Since(start) > time.Second
	}); err != nil {
		return err
	}
	if b.passed <= before || b.passed >= offered || b.unacked == 0 {
		return notMeasured("no renewed progress followed by a block (%d to %d, %d unacknowledged)", before, b.passed, b.unacked)
	}
	// The receiver may not see a queued FIN until it reads. Observe
	// the sending end too, then drain to check the actual framing.
	for !b.takerGone {
		peer, err := tcpSocket(b.there, b.here)
		if err != nil {
			return notMeasured("refusal end: %w", err)
		}
		if peer == nil || peer.state != tcpEstablished {
			break
		}
		if b.sampled.After(b.still.Add(ptF + ptTol)) {
			return errors.New("blocked refusal still open after renewed F and tolerance")
		}
		if err := sleepCtx(ctx, 20*time.Millisecond); err != nil {
			return err
		}
		if err := b.look(); err != nil {
			return err
		}
	}
	if time.Now().Before(b.moved.Add(ptF - ptTol)) {
		return fmt.Errorf("refusal ended %s after progress, before renewed F", time.Since(b.moved))
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = io.Copy(&prefix, br)
	return judgeRefusalEnd(prefix.Bytes(), hasChunked(fields), err)
}

func judgeRefusalEnd(raw []byte, chunked bool, end error) error {
	if end != nil && !isRuleReset(end) {
		return fmt.Errorf("reading cut refusal: %w", end)
	}
	if chunked {
		_, _, err := parseChunked(bufio.NewReader(bytes.NewReader(raw)))
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil
		}
		if err != nil {
			return err
		}
		return errors.New("last chunk on an incomplete refusal")
	}
	if end == nil {
		return errors.New("ordinary end of a cut refusal")
	}
	return nil
}
