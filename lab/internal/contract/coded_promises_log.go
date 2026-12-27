package contract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// FEAT-RULE-45 / TUNNEL-20 (T5): one log line says why a tunnel ended and how
// many bytes went each way. The time of the line is free. So the case ends one
// tunnel for each reason, records what a line may say about it, stops the proxy
// and reads its whole output after that.

const (
	ptMarkerUp      = "PT-T20-UPLOAD-MARKER-0123456789"
	ptMarkerDown    = "PT-T20-DOWNLOAD-MARKER-9876543210"
	ptHeaderSentine = "PT-T20-HEADER-SENTINEL-VALUE"
)

func runPtRuleTunnel20(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	return together(map[string]func() error{
		"every reason but shutdown": func() error { return ptLogCaseMainReasons(ctx, cc, k) },
		"shutdown":                  func() error { return ptLogCaseShutdown(ctx, cc, k) },
	})
}

// expectedLine is what the record of a tunnel says about its line. The counts
// are exact when both ends of a range are the same.
type expectedLine struct {
	clientAddr, target, reason string
	up, down                   [2]int64
}

func (e expectedLine) judge(lines []ptLogEntry, upstream string) error {
	var found []ptLogEntry
	for _, line := range lines {
		if line.obj["client_addr"] == e.clientAddr {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		return fmt.Errorf("%s: want one line %q for client %s, got %d in the whole output: %v",
			e.reason, ptTunnel, e.clientAddr, len(found), ptLogRawSummary(found))
	}
	entry := found[0]
	if err := ptValidateTunnelLine(entry, e.clientAddr, e.target, upstream, false); err != nil {
		return fmt.Errorf("%s: %w", e.reason, err)
	}
	if entry.obj["reason"] != e.reason {
		return fmt.Errorf("the reason is %q, want %q: %s", entry.obj["reason"], e.reason, entry.raw)
	}
	for field, want := range map[string][2]int64{"bytes_up": e.up, "bytes_down": e.down} {
		if got, _ := ptLogInt(entry.obj, field); got < want[0] || got > want[1] {
			return fmt.Errorf("%s: %s is %d, but %d to %d bytes were passed on", e.reason, field, got, want[0], want[1])
		}
	}
	return nil
}

// exchangeMarkers passes one marker each way, so that both counts are known.
func exchangeMarkers(t *tunnel) error {
	for _, d := range []struct {
		from, to *tunnelEnd
		text     string
	}{{t.client, t.far, ptMarkerUp}, {t.far, t.client, ptMarkerDown}} {
		if _, err := io.WriteString(d.from.conn, d.text); err != nil {
			return fmt.Errorf("write %s: %w", d.text, err)
		}
		got := make([]byte, len(d.text))
		_ = d.to.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(d.to.br, got); err != nil || string(got) != d.text {
			return fmt.Errorf("%s arrived as %q, %w", d.text, got, err)
		}
		_ = d.to.conn.SetReadDeadline(time.Time{})
	}
	return nil
}

// waitGone reads until a side has no connection any more. How it ends is the
// business of other cases.
func waitGone(e *tunnelEnd, limit time.Duration) error {
	if _, _, _, timedOut := ptStartStream(e.br).Wait(limit); timedOut {
		return fmt.Errorf("a connection of the tunnel was still there after %s", limit)
	}
	return nil
}

func ptLogCaseMainReasons(ctx context.Context, cc *CaseContext, k *env.KDC) error {
	const D = 2 * time.Second
	rig, err := newTunnelRig()
	if err != nil {
		return err
	}
	defer rig.close()
	rig.p, err = cc.startProxy(ctx, k, rig.srv.Addr(), nil, "-connect-ports", "443", "-idle-timeout", blockedT.String(), "-drain-timeout", D.String())
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var want []expectedLine
	expect := func(t *tunnel, reason string, up, down [2]int64) {
		mu.Lock()
		defer mu.Unlock()
		want = append(want, expectedLine{t.clientAddr, t.target, reason, up, down})
	}
	markers := func(t *tunnel, reason string) {
		up, down := int64(len(ptMarkerUp)), int64(len(ptMarkerDown))
		expect(t, reason, [2]int64{up, up}, [2]int64{down, down})
	}
	// with opens a tunnel for one reason.
	with := func(target string, use func(*tunnel) error, extra ...string) func() error {
		return func() error {
			t, err := rig.open(ctx, target, extra...)
			if err != nil {
				return err
			}
			defer t.client.conn.Close()
			return use(t)
		}
	}
	const gone = blockedT + ptF + 2*ptTol
	failures := together(map[string]func() error{
		"completed": with("completed.example:443", func(t *tunnel) error {
			if err := exchangeMarkers(t); err != nil {
				return err
			}
			for _, d := range [][2]*tunnelEnd{{t.client, t.far}, {t.far, t.client}} {
				if err := d[0].closeWrite(); err != nil {
					return notMeasured("end the sending: %w", err)
				}
				data, err, _, timedOut := ptStartStream(d[1].br).Wait(3 * time.Second)
				if timedOut || !errors.Is(err, io.EOF) || len(data) > 0 {
					return fmt.Errorf("an end of sending arrived as %q, %w, timed out: %v", data, err, timedOut)
				}
			}
			markers(t, "completed")
			return nil
		}, "X-Log-Sentinel: "+ptHeaderSentine),
		"client_aborted": with("client-abort.example:443", func(t *tunnel) error {
			if err := exchangeMarkers(t); err != nil {
				return err
			}
			closeRuleReset(t.client.conn)
			markers(t, "client_aborted")
			return waitGone(t.far, gone)
		}),
		"remote_aborted": with("remote-abort.example:443", func(t *tunnel) error {
			if err := exchangeMarkers(t); err != nil {
				return err
			}
			closeRuleReset(t.far.conn)
			markers(t, "remote_aborted")
			return waitGone(t.client, gone)
		}),
		"idle_timeout": with("idle.example:443", func(t *tunnel) error {
			if err := exchangeMarkers(t); err != nil {
				return err
			}
			markers(t, "idle_timeout")
			return errors.Join(waitGone(t.client, gone), waitGone(t.far, gone))
		}),
		"write_timeout": with("write.example:443", func(t *tunnel) error {
			b, err := block("silent client", t.opened, t.client, t.far)
			if err != nil {
				return err
			}
			if err := b.watch(ctx, b.over(blockedT)); err != nil {
				return err
			}
			n, err := b.arrived()
			if err != nil {
				return err
			}
			size := int64(len(trickleText(0)))
			if err := b.full(); err != nil {
				return err
			}
			if !b.takerGone {
				return errors.New("the silent client was not reset within T+F+1s")
			}
			// The count is exact when it stood still for a while before the end.
			if b.takerEnd.Sub(b.still) < ptTol {
				return notMeasured("the bytes for the client came to rest only %s before the end", b.takerEnd.Sub(b.still).Round(time.Millisecond))
			}
			expect(t, "write_timeout", [2]int64{int64(n) * size, int64(len(b.trickle)) * size}, [2]int64{b.passed, b.passed})
			_, _, _, timedOut := b.reply.Wait(2 * time.Second)
			if timedOut {
				return errors.New("the side that reads was still there after T+F+1s")
			}
			return nil
		}),
		"refused by the proxy":    func() error { return ptRefused(ctx, rig.p, "example.com:25") },
		"refused by the upstream": func() error { return ptRefused(ctx, rig.p, "refused.example:443") },
	})
	if failures != nil {
		return failures
	}

	if err := rig.p.Signal(syscall.SIGTERM); err != nil {
		return notMeasured("signal: %w", err)
	}
	if _, err := rig.p.Wait(D + 4*time.Second); err != nil {
		return fmt.Errorf("the proxy did not end at D=%s: %w", D, err)
	}
	lines := ptTunnelClosedLogs(rig.p.Stderr())
	rig.mu.Lock()
	tokens := rig.tokens
	rig.mu.Unlock()
	var errs []error
	for _, e := range want {
		errs = append(errs, e.judge(lines, rig.srv.Addr()))
	}
	if len(lines) > len(want) {
		errs = append(errs, fmt.Errorf("%d lines %q for %d tunnels and 2 refused CONNECTs: %v", len(lines), ptTunnel, len(want), ptLogRawSummary(lines)))
	}
	for _, line := range lines {
		errs = append(errs, ptCheckLogLineLeak(line, tokens))
	}
	for _, text := range rig.srv.Errors() {
		errs = append(errs, fmt.Errorf("upstream proxy: %s", text))
	}
	return errors.Join(errs...)
}

// ptRefused sends a CONNECT that gets a 403.
func ptRefused(ctx context.Context, p *env.Proxy, target string) error {
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	if err := ptWriteConnect(conn, target); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := ReadResponse(bufio.NewReader(conn), true)
	if err != nil {
		return fmt.Errorf("read the refusal: %w", err)
	}
	if resp.StatusCode != 403 {
		return fmt.Errorf("CONNECT %s: want 403, got %d", target, resp.StatusCode)
	}
	return nil
}

// ptCheckLogLineLeak looks for bytes of the tunnel, a token or another header
// field in a line. It reads the decoded strings of every field, so that JSON
// escapes hide nothing, and a part of a secret counts too.
func ptCheckLogLineLeak(line ptLogEntry, tokens []string) error {
	var texts []string
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			texts = append(texts, v)
		case []any:
			for _, e := range v {
				walk(e)
			}
		case map[string]any:
			for name, e := range v {
				texts = append(texts, name)
				walk(e)
			}
		}
	}
	walk(line.obj)
	all := strings.Join(texts, "\n")
	for _, name := range []string{"Proxy-Authorization", "Proxy-Authenticate", "Proxy-Authentication-Info", "X-Log-Sentinel", "Negotiate "} {
		if strings.Contains(strings.ToLower(all), strings.ToLower(name)) {
			return fmt.Errorf("the line %q has the header field %q: %s", ptTunnel, name, rawSnippet([]byte(line.raw), 256))
		}
	}
	const part = 16
	leaks := func(secret string) bool {
		for i := 0; i+part <= len(secret); i++ {
			if strings.Contains(all, secret[i:i+part]) {
				return true
			}
		}
		return false
	}
	for what, secrets := range map[string][]string{"payload": {ptMarkerUp, ptMarkerDown}, "a header field": {ptHeaderSentine}, "a token": tokens} {
		for _, secret := range secrets {
			if leaks(secret) {
				return fmt.Errorf("the line %q has %s in it: %s", ptTunnel, what, rawSnippet([]byte(line.raw), 256))
			}
		}
	}
	return nil
}
