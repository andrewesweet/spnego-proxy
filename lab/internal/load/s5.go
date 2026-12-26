package load

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"time"
)

const (
	// s5MaxOpenInFlight caps dials that have not yet had an answer.
	s5MaxOpenInFlight = 32
	// s5ReadSettle lets the bench read the proxy's cgroup before the next phase.
	s5ReadSettle = 100 * time.Millisecond
)

func emit(cfg *Config, ev Event) {
	if cfg.Progress == nil {
		return
	}
	ev.Type = "event"
	if ev.UnixNano == 0 {
		ev.UnixNano = time.Now().UnixNano()
	}
	cfg.Progress(ev)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func runS5(ctx context.Context, cfg *Config, res *Result) error {
	n := cfg.IdleTunnels
	conns := make([]net.Conn, n)
	crs := make([]*connReader, n)
	openErrs := make([]Errors, n)
	cs := newConnSet()
	defer cs.closeAll()

	// Open idle tunnels with at most 32 unanswered dials in flight.
	sem := make(chan struct{}, s5MaxOpenInFlight)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			conn, err := dialTCP(ctx, cfg.Target, cfg.Timeout)
			if err != nil {
				openErrs[idx].add(errorKind(err, "connect"))
				return
			}
			cr := newConnReader(conn, 64*1024)
			setDeadline(conn, cfg.Timeout)
			wbuf := make([]byte, 0, 128)
			if err := writeAll(conn, buildConnectRequest(wbuf, cfg.ConnectHost)); err != nil {
				openErrs[idx].add(errorKind(err, "write"))
				_ = conn.Close()
				return
			}
			if _, kind, _ := readHeaderOnly(cr); kind != "" {
				openErrs[idx].add(kind)
				_ = conn.Close()
				return
			}
			_ = conn.SetDeadline(time.Time{})
			conns[idx] = conn
			crs[idx] = cr
			cs.add(conn)
		}(i)
	}
	wg.Wait()
	var opened int64
	for _, c := range conns {
		if c != nil {
			opened++
		}
	}
	res.TunnelsOpened = opened
	res.Errors.mergeErrors(openErrs)
	emit(cfg, Event{Phase: "opened", Tunnels: n, Opened: int(opened)})
	if opened == 0 {
		return nil
	}

	// The idle reading is taken after every tunnel is open and one hold period.
	if !sleepCtx(ctx, cfg.Hold) {
		res.Unfinished = opened
		return nil
	}
	emit(cfg, Event{Phase: "idle", Tunnels: n, Opened: int(opened)})
	if !sleepCtx(ctx, s5ReadSettle) {
		res.Unfinished = opened
		return nil
	}

	// Echo a payload on every idle tunnel, check it, and leave the tunnel open.
	probeErrs := make([]Errors, n)
	probeHist := make([]Histogram, n)
	probeOK := make([]bool, n)
	for i := 0; i < n; i++ {
		if conns[i] == nil {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			conn := conns[idx]
			cr := crs[idx]
			start := time.Now()
			payload := make([]byte, cfg.ProbeSize)
			fillPayload(payload, seedFor(cfg.Seed, int64(idx))^0x51ed270b)
			_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
			if err := writeAll(conn, payload); err != nil {
				probeErrs[idx].add(errorKind(err, "write"))
				cs.remove(conn)
				_ = conn.Close()
				conns[idx] = nil
				return
			}
			got := make([]byte, len(payload))
			if err := cr.readExact(got); err != nil {
				kind := errorKind(err, "body")
				if err == io.EOF || err == io.ErrUnexpectedEOF {
					kind = "short_body"
				}
				probeErrs[idx].add(kind)
				cs.remove(conn)
				_ = conn.Close()
				conns[idx] = nil
				return
			}
			_ = conn.SetDeadline(time.Time{})
			if !bytes.Equal(got, payload) {
				probeErrs[idx].add("bad_hash")
				cs.remove(conn)
				_ = conn.Close()
				conns[idx] = nil
				return
			}
			probeHist[idx].Add(time.Since(start))
			probeOK[idx] = true
		}(i)
	}
	wg.Wait()
	var probed int64
	for _, ok := range probeOK {
		if ok {
			probed++
		}
	}
	res.TunnelsProbed = probed
	res.TunnelsProbeFailed = opened - probed
	if res.TunnelsProbeFailed < 0 {
		res.TunnelsProbeFailed = 0
	}
	res.Success = probed
	res.Unfinished = opened - probed
	if res.Unfinished < 0 {
		res.Unfinished = 0
	}
	res.BytesSent = probed * int64(cfg.ProbeSize)
	res.BytesReceived = probed * int64(cfg.ProbeSize)
	res.Errors.mergeErrors(probeErrs)
	var hist Histogram
	for i := range probeHist {
		hist.Merge(&probeHist[i])
	}
	res.Latency = hist.Summary()

	// The active reading is taken after every echo was checked, still open, one hold later.
	if !sleepCtx(ctx, cfg.Hold) {
		return nil
	}
	emit(cfg, Event{Phase: "active", Tunnels: n, Opened: int(opened), Probed: int(probed)})
	if !sleepCtx(ctx, s5ReadSettle) {
		return nil
	}
	res.DurationSeconds = cfg.Hold.Seconds()
	emit(cfg, Event{Phase: "probed", Tunnels: n, Opened: int(opened), Probed: int(probed)})
	return nil
}

func runS5burst(ctx context.Context, cfg *Config, res *Result) error {
	n := cfg.IdleTunnels
	conns := make([]net.Conn, n)
	openErrs := make([]Errors, n)
	lat := make([]time.Duration, n)
	ok := make([]bool, n)
	cs := newConnSet()
	defer cs.closeAll()

	start := make(chan struct{})
	var ready, wg sync.WaitGroup
	for i := 0; i < n; i++ {
		ready.Add(1)
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ready.Done()
			select {
			case <-start:
			case <-ctx.Done():
				return
			}
			t0 := time.Now()
			conn, err := dialTCP(ctx, cfg.Target, cfg.Timeout)
			if err != nil {
				openErrs[idx].add(errorKind(err, "connect"))
				return
			}
			cr := newConnReader(conn, 64*1024)
			setDeadline(conn, cfg.Timeout)
			wbuf := make([]byte, 0, 128)
			if err := writeAll(conn, buildConnectRequest(wbuf, cfg.ConnectHost)); err != nil {
				openErrs[idx].add(errorKind(err, "write"))
				_ = conn.Close()
				return
			}
			if _, kind, _ := readHeaderOnly(cr); kind != "" {
				openErrs[idx].add(kind)
				_ = conn.Close()
				return
			}
			_ = conn.SetDeadline(time.Time{})
			conns[idx] = conn
			cs.add(conn)
			lat[idx] = time.Since(t0)
			ok[idx] = true
		}(i)
	}
	ready.Wait()
	close(start)
	wg.Wait()
	res.Errors.mergeErrors(openErrs)
	var opened int64
	var hist Histogram
	var last time.Duration
	for i := range conns {
		if ok[i] {
			opened++
			hist.Add(lat[i])
			if lat[i] > last {
				last = lat[i]
			}
		}
	}
	res.TunnelsOpened = opened
	res.Success = opened
	res.OpenLatency = hist.Summary()
	res.LastOpenMs = float64(last) / float64(time.Millisecond)
	res.DurationSeconds = res.LastOpenMs / 1000
	return nil
}

// mergeErrors adds each per-tunnel error bucket to e.
func (e *Errors) mergeErrors(list []Errors) {
	for i := range list {
		e.merge(list[i])
	}
}
