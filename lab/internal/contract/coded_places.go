package contract

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// This file holds the black-box contract cases for TUNNEL-19, the clients
// above K, and the limits W, F and Q that go with them. It also checks the
// refusal shape of TUNNEL-8 and 9 and the signal behaviour of TUNNEL-17.
//
// The cases use a live fixture: a fresh KDC with a counting relay, a recording
// upstream proxy and the contestant binary. A refusal may be up to 1 s late,
// but never early. Failures from independent checks are joined so that one run
// reports all of them.

const (
	placeW   = 3 * time.Second
	placeF   = 5 * time.Second
	placeQ   = 64
	placeTol = time.Second
)

type placeRawResponse struct {
	data     []byte
	endErr   error
	timedOut bool
	firstAt  time.Time
	endAt    time.Time
}

// placeReadRaw reads from conn until EOF, a non-timeout error, or a deadline.
// firstDeadline bounds the first byte. After that byte arrives the read gets
// afterFirst to finish. A timeout before any byte leaves firstAt zero.
func placeReadRaw(conn net.Conn, firstDeadline time.Time, afterFirst time.Duration) placeRawResponse {
	_ = conn.SetReadDeadline(firstDeadline)
	var res placeRawResponse
	buf := make([]byte, 32<<10)
	extended := false
	for {
		n, err := conn.Read(buf)
		now := time.Now()
		if n > 0 {
			if len(res.data) == 0 {
				res.firstAt = now
			}
			res.data = append(res.data, buf[:n]...)
			if !extended && afterFirst > 0 {
				extended = true
				_ = conn.SetReadDeadline(now.Add(afterFirst))
			}
		}
		if err == nil {
			continue
		}
		res.endErr = err
		res.endAt = now
		if isRuleTimeout(err) {
			res.timedOut = true
		}
		return res
	}
}

func placeFieldValues(fields []HeaderField, name string) []string {
	var out []string
	for _, f := range fields {
		if strings.EqualFold(f.Name, name) {
			out = append(out, f.Value)
		}
	}
	return out
}

func placeHasClose(fields []HeaderField) bool {
	for _, v := range placeFieldValues(fields, "Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "close") {
				return true
			}
		}
	}
	return false
}

func placeCheckOwnProxyStatus(fields []HeaderField, want string) error {
	members := ptProxyStatusMembers(fields)
	if len(members) == 0 {
		return fmt.Errorf("no Proxy-Status field; want last member spnego-proxy; error=%s", want)
	}
	last, err := ptParseStatusMember(members[len(members)-1])
	if err != nil {
		return fmt.Errorf("Proxy-Status: %w", err)
	}
	if !strings.EqualFold(last.name, "spnego-proxy") || last.params["error"] != want {
		return fmt.Errorf("last Proxy-Status member is %q; want spnego-proxy with error=%s", last.raw, want)
	}
	return nil
}

func placeCheckWaitTiming(label string, elapsed time.Duration) error {
	if elapsed < placeW {
		return fmt.Errorf("%s: answer came %s after the connect; want no refusal before W (%s)",
			label, elapsed.Round(time.Millisecond), placeW.String())
	}
	if elapsed > placeW+placeTol {
		return fmt.Errorf("%s: answer came %s after the connect; want W+1s (%s) at most",
			label, elapsed.Round(time.Millisecond), (placeW + placeTol).String())
	}
	return nil
}

// placeValidateRefusal checks one refusal and the end of its connection. For
// HEAD it also checks that no content follows the header section. It returns
// the parsed status when one was present.
func placeValidateRefusal(label string, r placeRawResponse, headOnly bool, wantStatus int, wantError string, requireClose bool) (int, error) {
	var fails []error
	add := func(format string, args ...any) {
		fails = append(fails, fmt.Errorf("%s: %s", label, fmt.Sprintf(format, args...)))
	}
	if len(r.data) == 0 {
		if r.timedOut {
			add("no answer before the deadline")
		} else {
			add("connection closed without an answer (%v)", r.endErr)
		}
		return 0, errors.Join(fails...)
	}
	var status int
	var fields []HeaderField
	if headOnly {
		br := bufio.NewReaderSize(bytes.NewReader(r.data), 8<<10)
		line, err := readLineLimited(br, 1<<20)
		if err != nil {
			add("read status line: %v", err)
			return 0, errors.Join(fails...)
		}
		_, code, _, perr := parseStatusLine(line)
		if perr != nil {
			add("status line: %v", perr)
			return 0, errors.Join(fails...)
		}
		f, rawFields, ferr := parseFields(br)
		if ferr != nil {
			add("parse headers: %v", ferr)
			return 0, errors.Join(fails...)
		}
		status, fields = code, f
		headLen := len(line) + 2 + len(rawFields)
		if headLen < len(r.data) {
			add("HEAD response has %d byte(s) of content after the header section: %s",
				len(r.data)-headLen, rawSnippet(r.data[headLen:], 128))
		}
	} else {
		responses, perr := parseRawHTTPResponses(r.data, false)
		if perr != nil {
			add("parse response: %v; raw bytes %s", perr, rawSnippet(r.data, 512))
			return 0, errors.Join(fails...)
		}
		finals := finalHTTPResponses(responses)
		if len(finals) != 1 {
			add("want exactly one final answer, got %d final(s) from %d response head(s); raw bytes %s",
				len(finals), len(responses), rawSnippet(r.data, 512))
		}
		if len(finals) > 0 {
			status = finals[0].status
			fields = finals[0].fields
			if !finals[0].bodyComplete {
				add("response body was cut before its end; raw bytes %s", rawSnippet(r.data, 512))
			}
		}
	}
	if r.timedOut {
		add("connection stayed open after the refusal; want the proxy's own end at once")
	} else if !errors.Is(r.endErr, io.EOF) {
		add("connection ended with %v after the refusal; want FIN (EOF)", r.endErr)
	}
	if status == 0 && fields == nil {
		return 0, errors.Join(fails...)
	}
	if status != wantStatus {
		add("status: want %d, got %d", wantStatus, status)
	}
	if err := placeCheckOwnProxyStatus(fields, wantError); err != nil {
		add("%v", err)
	}
	if wantStatus == 503 && len(placeFieldValues(fields, "Retry-After")) != 0 {
		add("Retry-After present (%q); want absent", strings.Join(placeFieldValues(fields, "Retry-After"), ", "))
	}
	if requireClose && !placeHasClose(fields) {
		add("Connection: want close, got %q", strings.Join(placeFieldValues(fields, "Connection"), ", "))
	}
	return status, errors.Join(fails...)
}

func placeDialFrom(ctx context.Context, addr, localIP string) (net.Conn, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	if localIP != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(localIP)}
	}
	return d.DialContext(ctx, "tcp", addr)
}

func placeHoldIdle(ctx context.Context, p *env.Proxy, label string) (net.Conn, error) {
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return nil, fmt.Errorf("%s: dial proxy: %w", label, err)
	}
	if err := sleepCtx(ctx, 150*time.Millisecond); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func placeUntil(ctx context.Context, deadline time.Time) error {
	return sleepCtx(ctx, time.Until(deadline))
}

func placeCheckQuiet(ctx context.Context, label string, up *RecordingUpstream, baseConns, baseReqs int, relay *env.KDCProxy, baseKDC kdcCount) error {
	if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
		return err
	}
	var fails []error
	if conns, reqs := up.Connections(), len(up.Requests()); conns != baseConns || reqs != baseReqs {
		fails = append(fails, fmt.Errorf("%s: upstream got %d new connection(s) and %d new request(s); want no contact",
			label, conns-baseConns, reqs-baseReqs))
	}
	if err := silentKDC(ctx, relay, baseKDC, label); err != nil {
		fails = append(fails, err)
	}
	return errors.Join(fails...)
}

func placeStableSockets(ctx context.Context, pid int, limit time.Duration) (int, error) {
	deadline := time.Now().Add(limit)
	last := -1
	var since time.Time
	for {
		s, _, err := countFDSplit(pid)
		if err != nil {
			return 0, err
		}
		now := time.Now()
		if s == last {
			if now.Sub(since) >= 100*time.Millisecond {
				return s, nil
			}
		} else {
			last, since = s, now
		}
		if now.After(deadline) {
			return last, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func placeSockets(pid int) (int, error) {
	sockets, _, err := countFDSplit(pid)
	return sockets, err
}

func placeWaitSockets(ctx context.Context, pid, baseline, want int, deadline time.Time) (int, error) {
	last := 0
	for {
		s, err := placeSockets(pid)
		if err != nil {
			return 0, err
		}
		last = s - baseline
		if last >= want || !time.Now().Before(deadline) {
			return last, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func placeDrainWrites(conn net.Conn, label string) error {
	start := time.Now()
	for time.Since(start) < 700*time.Millisecond {
		_ = conn.SetWriteDeadline(time.Now().Add(placeTol))
		if _, err := io.WriteString(conn, "late-request"); err != nil {
			return fmt.Errorf("%s: client could send for only %s after the 503; the final drain ended early: %w",
				label, time.Since(start).Round(time.Millisecond), err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	return nil
}

// ---------------------------------------------------------------------------
// Wait, refusal shape, HEAD, silent, FIN, no contact and no second reply.

func runRulePlacesWait(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-connect-ports", "443", "-max-conns", "1")
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := WaitPseudonym(ctx, p); err != nil {
		return err
	}
	idle, err := placeHoldIdle(ctx, p, "K=1 idle connection")
	if err != nil {
		return err
	}
	defer idle.Close()

	baseKDC := countKDC(relay)
	baseConns, baseReqs := up.Connections(), len(up.Requests())

	type waiterSpec struct {
		name string
		send string
		fin  bool
		head bool
	}
	waiters := []waiterSpec{
		{name: "silent"},
		{name: "HEAD", send: "HEAD http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", head: true},
		{name: "FIN", send: "CONNECT fin.example:443 HTTP/1.1\r\nHost: fin.example:443\r\n\r\n", fin: true},
		{name: "pipelined", send: "CONNECT pipe.example:443 HTTP/1.1\r\nHost: pipe.example:443\r\n\r\nGET http://second.example/ HTTP/1.1\r\nHost: second.example\r\n\r\n"},
	}
	type waiter struct {
		spec  waiterSpec
		conn  net.Conn
		start time.Time
		res   placeRawResponse
	}
	var failures []error
	var active []*waiter
	for _, spec := range waiters {
		at := time.Now()
		conn, derr := ptDialProxy(ctx, p.Addr)
		if derr != nil {
			failures = append(failures, fmt.Errorf("%s: dial proxy: %w", spec.name, derr))
			continue
		}
		w := &waiter{spec: spec, conn: conn, start: at}
		active = append(active, w)
		if spec.send != "" {
			_ = conn.SetWriteDeadline(time.Now().Add(placeTol))
			if _, werr := io.WriteString(conn, spec.send); werr != nil {
				failures = append(failures, fmt.Errorf("%s: write: %w", spec.name, werr))
				continue
			}
		}
		if spec.fin {
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				if werr := cw.CloseWrite(); werr != nil {
					failures = append(failures, fmt.Errorf("%s: half-close: %w", spec.name, werr))
				}
			} else {
				failures = append(failures, fmt.Errorf("%s: connection cannot CloseWrite", spec.name))
			}
		}
	}
	var wg sync.WaitGroup
	for _, w := range active {
		wg.Go(func() {
			w.res = placeReadRaw(w.conn, w.start.Add(placeW+placeTol+500*time.Millisecond), placeTol)
		})
	}
	wg.Wait()

	for _, w := range active {
		label := w.spec.name
		if len(w.res.data) == 0 {
			if w.res.timedOut {
				failures = append(failures, fmt.Errorf("%s: no 503 within W+1s (%s) of connect; raw none",
					label, (placeW+placeTol).String()))
			} else {
				failures = append(failures, fmt.Errorf("%s: connection ended without a 503 (%v); raw none",
					label, w.res.endErr))
			}
			continue
		}
		if err := placeCheckWaitTiming(label, w.res.firstAt.Sub(w.start)); err != nil {
			failures = append(failures, err)
		}
		if _, err := placeValidateRefusal(label, w.res, w.spec.head, 503, "proxy_internal_response", true); err != nil {
			failures = append(failures, err)
		}
		if label == "pipelined" && !w.res.timedOut && errors.Is(w.res.endErr, io.EOF) {
			if err := placeDrainWrites(w.conn, label); err != nil {
				failures = append(failures, err)
			}
		}
	}
	if err := placeCheckQuiet(ctx, "waiting clients", up, baseConns, baseReqs, relay, baseKDC); err != nil {
		failures = append(failures, err)
	}
	for _, w := range active {
		_ = w.conn.Close()
	}
	return errors.Join(failures...)
}

// ---------------------------------------------------------------------------
// Deny immediately at K, even when the proxy is full.

func runRulePlacesDeny(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil,
		"-connect-ports", "443", "-max-conns", "1", "-allowed-ips", "127.0.0.1/32")
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := WaitPseudonym(ctx, p); err != nil {
		return err
	}
	idle, err := placeHoldIdle(ctx, p, "K=1 idle connection")
	if err != nil {
		return err
	}
	defer idle.Close()
	baseKDC := countKDC(relay)
	baseConns, baseReqs := up.Connections(), len(up.Requests())

	var failures []error
	at := time.Now()
	denied, err := placeDialFrom(ctx, p.Addr, "127.0.0.2")
	if err != nil {
		return notMeasured("dial from loopback source 127.0.0.2: %w", err)
	}
	defer denied.Close()
	res := placeReadRaw(denied, at.Add(placeTol+500*time.Millisecond), placeTol)
	if len(res.data) == 0 {
		if res.timedOut {
			failures = append(failures, fmt.Errorf("excluded client got no 403 within 1s while K was full; it waited instead of being denied at once"))
		} else {
			failures = append(failures, fmt.Errorf("excluded client connection ended without a 403 (%v)", res.endErr))
		}
	} else {
		if elapsed := res.firstAt.Sub(at); elapsed > placeTol {
			failures = append(failures, fmt.Errorf("excluded client got its answer %s after connect; want its 403 at once (+1s tolerance)",
				elapsed.Round(time.Millisecond)))
		}
		if _, err := placeValidateRefusal("excluded client", res, false, 403, "http_request_denied", false); err != nil {
			failures = append(failures, err)
		}
	}
	if err := placeCheckQuiet(ctx, "excluded client", up, baseConns, baseReqs, relay, baseKDC); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

// ---------------------------------------------------------------------------
// Q=64, the listen queue, and Q places held until the final drain F.

func runRulePlacesQueue(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-connect-ports", "443", "-max-conns", "1")
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := WaitPseudonym(ctx, p); err != nil {
		return err
	}
	pid, err := findProxyPID(ctx, p.PID, cmp.Or(cc.executable, cc.Bin))
	if err != nil {
		return notMeasured("find the proxy process for descriptor counts: %w", err)
	}
	baseSockets, err := placeStableSockets(ctx, pid, time.Second)
	if err != nil {
		return notMeasured("count proxy sockets: %w", err)
	}
	idle, err := placeHoldIdle(ctx, p, "K=1 idle connection")
	if err != nil {
		return err
	}
	defer idle.Close()
	baseKDC := countKDC(relay)
	baseConns, baseReqs := up.Connections(), len(up.Requests())

	var failures []error
	const wantDelta = 1 + placeQ
	t0 := time.Now()
	conns := make([]net.Conn, 0, placeQ+1)
	for range placeQ + 1 {
		conn, derr := ptDialProxy(ctx, p.Addr)
		if derr != nil {
			for _, c := range conns {
				_ = c.Close()
			}
			return fmt.Errorf("dial waiting client %d: %w", len(conns)+1, derr)
		}
		conns = append(conns, conn)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	delta, err := placeWaitSockets(ctx, pid, baseSockets, wantDelta, t0.Add(1900*time.Millisecond))
	if err != nil {
		return notMeasured("count proxy sockets: %w", err)
	}
	if delta != wantDelta {
		failures = append(failures, fmt.Errorf("with one served connection and %d silent clients, the proxy holds %d socket(s) above baseline; want K+Q=%d (K=1, Q=%d)",
			placeQ+1, delta, wantDelta, placeQ))
	}

	results := make([]placeRawResponse, len(conns))
	var wg sync.WaitGroup
	for i, conn := range conns {
		wg.Go(func() {
			results[i] = placeReadRaw(conn, t0.Add(placeW+placeTol+500*time.Millisecond), placeTol)
		})
	}
	if err := placeUntil(ctx, t0.Add(placeW+placeTol)); err != nil {
		wg.Wait()
		return err
	}
	if sockets, serr := placeSockets(pid); serr == nil {
		if got := sockets - baseSockets; got != wantDelta {
			failures = append(failures, fmt.Errorf("at W+1s the proxy holds %d socket(s) above baseline; want K+Q=%d during the final drains",
				got, wantDelta))
		}
	} else {
		failures = append(failures, notMeasured("count proxy sockets at W+1s: %w", serr))
	}
	wg.Wait()

	queued := []int{}
	responders := 0
	for i, res := range results {
		label := fmt.Sprintf("waiting client %d", i+1)
		if len(res.data) == 0 {
			if res.timedOut {
				queued = append(queued, i)
			} else {
				failures = append(failures, fmt.Errorf("%s: connection ended without an answer while waiting (%v)", label, res.endErr))
			}
			continue
		}
		responders++
		if err := placeCheckWaitTiming(label, res.firstAt.Sub(t0)); err != nil {
			failures = append(failures, err)
		}
		if _, err := placeValidateRefusal(label, res, false, 503, "proxy_internal_response", true); err != nil {
			failures = append(failures, err)
		}
	}
	if responders != placeQ || len(queued) != 1 {
		failures = append(failures, fmt.Errorf("before W+1s got %d refusals and %d silent queued connection(s); want Q=%d refusals and 1 connection left in the listen queue",
			responders, len(queued), placeQ))
	}

	if len(queued) == 1 {
		qconn := conns[queued[0]]
		beforeF := t0.Add(placeW + placeF - placeTol)
		var early placeRawResponse
		if !time.Now().Before(beforeF) {
			failures = append(failures, notMeasured("case reached the queued-client check after W+F-1s"))
		} else {
			early = placeReadRaw(qconn, beforeF, placeTol)
			if len(early.data) > 0 {
				failures = append(failures, fmt.Errorf("queued client got an answer at %s after connect; Q places were freed before the final drain F (want no answer before W+F-1s=%s)",
					early.firstAt.Sub(t0).Round(time.Millisecond), (placeW+placeF-placeTol).String()))
				if _, err := placeValidateRefusal("queued client early", early, false, 503, "proxy_internal_response", true); err != nil {
					failures = append(failures, err)
				}
			} else if !early.timedOut {
				failures = append(failures, fmt.Errorf("queued client connection closed after %s; want it to stay in the listen queue until a Q place frees at F",
					early.endAt.Sub(t0).Round(time.Millisecond)))
			}
		}
		_ = placeUntil(ctx, beforeF)
		if sockets, serr := placeSockets(pid); serr == nil {
			if got := sockets - baseSockets; got != wantDelta {
				failures = append(failures, fmt.Errorf("at W+F-1s the proxy holds %d socket(s) above baseline; want K+Q=%d while Q places drain until F",
					got, wantDelta))
			}
		} else {
			failures = append(failures, notMeasured("count proxy sockets at W+F-1s: %w", serr))
		}
		if len(early.data) == 0 && early.timedOut {
			// The queued client must eventually be served or refused after a Q
			// place frees at F, then wait W again.
			deadline := t0.Add(placeW + placeF + placeW + 2*time.Second)
			res := placeReadRaw(qconn, deadline, placeTol)
			if len(res.data) == 0 {
				if res.timedOut {
					failures = append(failures, fmt.Errorf("queued client got no 503 by %s after connect; want a refusal after W+F+W plus tolerance",
						(placeW+placeF+placeW+2*time.Second).String()))
				} else {
					failures = append(failures, fmt.Errorf("queued client connection closed without a 503 (%v)", res.endErr))
				}
			} else {
				if elapsed := res.firstAt.Sub(t0); elapsed < 2*placeW+placeF-placeTol {
					failures = append(failures, fmt.Errorf("queued client answer came %s after connect; want another W after the first drain (2W+F-1s at least)",
						elapsed.Round(time.Millisecond)))
				}
				if _, err := placeValidateRefusal("queued client", res, false, 503, "proxy_internal_response", true); err != nil {
					failures = append(failures, err)
				}
			}
		}
	}
	if err := placeCheckQuiet(ctx, "queued clients", up, baseConns, baseReqs, relay, baseKDC); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

// ---------------------------------------------------------------------------
// Signal while clients wait, a drain that outlives the signal, and D cutting
// a drain before F.

func placeSignalScenarioDrain(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	const D = 8 * time.Second
	p, err := cc.startProxy(ctx, k, up.Addr, nil,
		"-connect-ports", "443", "-max-conns", "1", "-drain-timeout", D.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := WaitPseudonym(ctx, p); err != nil {
		return err
	}
	idle, err := placeHoldIdle(ctx, p, "K=1 idle connection")
	if err != nil {
		return err
	}
	defer idle.Close()
	baseKDC := countKDC(relay)
	baseConns, baseReqs := up.Connections(), len(up.Requests())
	var failures []error

	// A client refused before the signal stays in its final drain. The
	// process must not end before that drain, and the wait of a client that
	// arrives at the signal must end at once.
	firstAt := time.Now()
	first, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial first waiting client: %w", err)
	}
	defer first.Close()
	firstRes := placeReadRaw(first, firstAt.Add(placeW+placeTol+500*time.Millisecond), placeTol)
	var lastDrainStart time.Time
	if len(firstRes.data) == 0 {
		if firstRes.timedOut {
			failures = append(failures, fmt.Errorf("first waiting client got no 503 within W+1s while K was full"))
		} else {
			failures = append(failures, fmt.Errorf("first waiting client connection closed without a 503 (%v)", firstRes.endErr))
		}
	} else {
		if err := placeCheckWaitTiming("first waiting client", firstRes.firstAt.Sub(firstAt)); err != nil {
			failures = append(failures, err)
		}
		if _, err := placeValidateRefusal("first waiting client", firstRes, false, 503, "proxy_internal_response", true); err != nil {
			failures = append(failures, err)
		}
		lastDrainStart = firstRes.firstAt
	}

	if err := sleepCtx(ctx, 200*time.Millisecond); err != nil {
		return errors.Join(append(failures, err)...)
	}
	second, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		failures = append(failures, fmt.Errorf("dial second waiting client: %w", err))
		return errors.Join(failures...)
	}
	defer second.Close()
	if err := sleepCtx(ctx, 150*time.Millisecond); err != nil {
		return errors.Join(append(failures, err)...)
	}
	tSignal := time.Now()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		failures = append(failures, fmt.Errorf("signal: %w", err))
	}
	secondRes := placeReadRaw(second, tSignal.Add(placeTol+500*time.Millisecond), placeTol)
	if len(secondRes.data) == 0 {
		if secondRes.timedOut {
			failures = append(failures, fmt.Errorf("client waiting at the signal got neither a 503 nor a close within 1s of the signal"))
		}
	} else {
		if elapsed := secondRes.firstAt.Sub(tSignal); elapsed > placeTol {
			failures = append(failures, fmt.Errorf("client waiting at the signal got its answer %s after the signal; want at once (+1s tolerance)",
				elapsed.Round(time.Millisecond)))
		}
		if _, err := placeValidateRefusal("client waiting at signal", secondRes, false, 503, "proxy_internal_response", true); err != nil {
			failures = append(failures, err)
		}
		if secondRes.firstAt.After(lastDrainStart) {
			lastDrainStart = secondRes.firstAt
		}
	}
	_ = idle.Close()
	if err := placeCheckQuiet(ctx, "clients waiting at signal", up, baseConns, baseReqs, relay, baseKDC); err != nil {
		failures = append(failures, err)
	}
	waitFor := time.Until(tSignal.Add(D + placeTol + time.Second))
	code, werr := p.Wait(waitFor)
	exitAt := time.Now()
	if werr != nil {
		failures = append(failures, fmt.Errorf("proxy did not exit after the signal and its final drains: %w", werr))
	} else if code != 0 {
		failures = append(failures, fmt.Errorf("exit code after signal: want 0, got %d", code))
	}
	if !lastDrainStart.IsZero() && exitAt.Before(lastDrainStart.Add(placeF-placeTol)) {
		failures = append(failures, fmt.Errorf("proxy exited %s after the last 503; want the final drain F=%s to finish first (tolerance 1s)",
			exitAt.Sub(lastDrainStart).Round(time.Millisecond), placeF))
	}
	if exitAt.Sub(tSignal) > D+placeTol {
		failures = append(failures, fmt.Errorf("proxy exited %s after the signal with D=%s; want within D+1s",
			exitAt.Sub(tSignal).Round(time.Millisecond), D))
	}
	return errors.Join(failures...)
}

func placeSignalScenarioD(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	const D = 2 * time.Second
	p, err := cc.startProxy(ctx, k, up.Addr, nil,
		"-connect-ports", "443", "-max-conns", "1", "-drain-timeout", D.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := WaitPseudonym(ctx, p); err != nil {
		return err
	}
	idle, err := placeHoldIdle(ctx, p, "K=1 idle connection")
	if err != nil {
		return err
	}
	defer idle.Close()
	baseKDC := countKDC(relay)
	baseConns, baseReqs := up.Connections(), len(up.Requests())
	var failures []error

	waiter, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial waiting client: %w", err)
	}
	defer waiter.Close()
	if err := sleepCtx(ctx, 300*time.Millisecond); err != nil {
		return err
	}
	tSignal := time.Now()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("signal: %w", err)
	}
	res := placeReadRaw(waiter, tSignal.Add(placeTol+500*time.Millisecond), placeTol)
	got503 := false
	if len(res.data) == 0 {
		if res.timedOut {
			failures = append(failures, fmt.Errorf("client waiting at the signal got neither a 503 nor a close within 1s"))
		}
	} else {
		if elapsed := res.firstAt.Sub(tSignal); elapsed > placeTol {
			failures = append(failures, fmt.Errorf("client waiting at the signal got its answer %s after the signal; want at once (+1s tolerance)",
				elapsed.Round(time.Millisecond)))
		}
		status, verr := placeValidateRefusal("client waiting at signal", res, false, 503, "proxy_internal_response", true)
		if verr != nil {
			failures = append(failures, verr)
		}
		got503 = status == 503
	}
	_ = idle.Close()
	if err := placeCheckQuiet(ctx, "client waiting at D-signal", up, baseConns, baseReqs, relay, baseKDC); err != nil {
		failures = append(failures, err)
	}
	waitFor := time.Until(tSignal.Add(D + placeTol + time.Second))
	code, werr := p.Wait(waitFor)
	exitAt := time.Now()
	if werr != nil {
		failures = append(failures, fmt.Errorf("proxy did not exit with D=%s: %w", D, werr))
	} else if code != 0 {
		failures = append(failures, fmt.Errorf("exit code with D=%s: want 0, got %d", D, code))
	}
	if got503 {
		if exitAt.Before(tSignal.Add(D - placeTol)) {
			failures = append(failures, fmt.Errorf("proxy exited %s after the signal with D=%s and a refused client still draining; want the drain to last until D (tolerance 1s)",
				exitAt.Sub(tSignal).Round(time.Millisecond), D))
		}
	}
	if exitAt.Sub(tSignal) > D+placeTol {
		failures = append(failures, fmt.Errorf("proxy exited %s after the signal with D=%s; want within D+1s",
			exitAt.Sub(tSignal).Round(time.Millisecond), D))
	}
	return errors.Join(failures...)
}

func placeSignalScenarioQueue(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	const D = 8 * time.Second
	p, err := cc.startProxy(ctx, k, up.Addr, nil,
		"-connect-ports", "443", "-max-conns", "1", "-drain-timeout", D.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := WaitPseudonym(ctx, p); err != nil {
		return err
	}
	idle, err := placeHoldIdle(ctx, p, "K=1 idle connection")
	if err != nil {
		return err
	}
	defer idle.Close()
	baseKDC := countKDC(relay)
	baseConns, baseReqs := up.Connections(), len(up.Requests())
	var failures []error
	conns := make([]net.Conn, 0, placeQ+1)
	for range placeQ + 1 {
		conn, derr := ptDialProxy(ctx, p.Addr)
		if derr != nil {
			for _, c := range conns {
				_ = c.Close()
			}
			return fmt.Errorf("dial waiting client: %w", derr)
		}
		conns = append(conns, conn)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	if err := sleepCtx(ctx, 500*time.Millisecond); err != nil {
		return err
	}
	tSignal := time.Now()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("signal: %w", err)
	}
	_ = idle.Close()
	results := make([]placeRawResponse, len(conns))
	var wg sync.WaitGroup
	for i, conn := range conns {
		wg.Go(func() {
			results[i] = placeReadRaw(conn, tSignal.Add(placeTol+500*time.Millisecond), placeTol)
		})
	}
	wg.Wait()
	refused := 0
	last503 := time.Time{}
	for i, res := range results {
		label := fmt.Sprintf("client waiting at signal %d", i+1)
		if len(res.data) == 0 {
			if res.timedOut {
				failures = append(failures, fmt.Errorf("%s: got neither a 503 nor a close within 1s of the signal", label))
			}
			continue
		}
		if elapsed := res.firstAt.Sub(tSignal); elapsed > placeTol {
			failures = append(failures, fmt.Errorf("%s: answer came %s after the signal; want at once (+1s tolerance)",
				label, elapsed.Round(time.Millisecond)))
		}
		status, verr := placeValidateRefusal(label, res, false, 503, "proxy_internal_response", true)
		if verr != nil {
			failures = append(failures, verr)
		}
		if status == 503 {
			refused++
			if res.firstAt.After(last503) {
				last503 = res.firstAt
			}
		}
	}
	if refused > placeQ {
		failures = append(failures, fmt.Errorf("at the signal %d clients got a 503; want at most Q=%d, with the rest of the listen queue closed or reset",
			refused, placeQ))
	}
	_ = idle.Close()
	if err := placeCheckQuiet(ctx, "queue at signal", up, baseConns, baseReqs, relay, baseKDC); err != nil {
		failures = append(failures, err)
	}
	waitFor := time.Until(tSignal.Add(D + placeTol + time.Second))
	code, werr := p.Wait(waitFor)
	exitAt := time.Now()
	if werr != nil {
		failures = append(failures, fmt.Errorf("proxy did not exit after the signal and drains: %w", werr))
	} else if code != 0 {
		failures = append(failures, fmt.Errorf("exit code after signal: want 0, got %d", code))
	}
	if refused > 0 && exitAt.Before(last503.Add(placeF-placeTol)) {
		failures = append(failures, fmt.Errorf("proxy exited %s after the last 503; want the final drain F=%s to finish first (tolerance 1s)",
			exitAt.Sub(last503).Round(time.Millisecond), placeF))
	}
	if exitAt.Sub(tSignal) > D+placeTol {
		failures = append(failures, fmt.Errorf("proxy exited %s after the signal with D=%s; want within D+1s",
			exitAt.Sub(tSignal).Round(time.Millisecond), D))
	}
	return errors.Join(failures...)
}

func runRulePlacesSignal(ctx context.Context, cc *CaseContext) error {
	var failures []error
	for _, part := range []struct {
		name string
		run  func(context.Context, *CaseContext) error
	}{
		{"drain at signal", placeSignalScenarioDrain},
		{"D cuts drain", placeSignalScenarioD},
		{"queue at signal", placeSignalScenarioQueue},
	} {
		if err := part.run(ctx, cc); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", part.name, err))
		}
	}
	return errors.Join(failures...)
}

func init() {
	registerCoded(CodedCase{
		ID: "rule-places-wait", Catalogue: "FEAT-RULE-44", Parallel: true,
		Catches: "serves or contacts anyone for a waiting client, refuses before W or after W+1s, sends content to HEAD, drops a silent or half-closed waiter, wrong 503 Proxy-Status/Connection/Retry-After, or answers a second request",
		Run:     runRulePlacesWait,
	})
	registerCoded(CodedCase{
		ID: "rule-places-deny", Catalogue: "FEAT-RULE-44", Parallel: true,
		Catches: "lets an -allowed-ips excluded client wait for W or get a 503 instead of its 403 at once while K is full, or contacts the far side for it",
		Run:     runRulePlacesDeny,
	})
	registerCoded(CodedCase{
		ID: "rule-places-queue", Catalogue: "FEAT-RULE-44", Parallel: true,
		Catches: "takes more or fewer than Q=64 clients above K, frees Q places before the final drain F, holds them past F, loses a queued client, or contacts the far side while clients wait",
		Run:     runRulePlacesQueue,
	})
	registerCoded(CodedCase{
		ID: "rule-places-signal", Catalogue: "FEAT-RULE-44", Parallel: true,
		Catches: "serves a waiting client after the signal, leaves a waiter hanging, refuses more than Q above K, exits before a refused client's final drain F or past D, or cuts the drain at D wrong",
		Run:     runRulePlacesSignal,
	})
}
