package load

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"time"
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

func runS5(ctx context.Context, cfg *Config, res *Result) error {
	n := cfg.IdleTunnels
	conns := make([]net.Conn, n)
	openErrs := make([]Errors, n)
	cs := newConnSet()
	defer cs.closeAll()

	// Open all idle tunnels concurrently.
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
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
	if opened > 0 {
		emit(cfg, Event{Phase: "holding", Tunnels: n, Opened: int(opened)})
		timer := time.NewTimer(cfg.Hold)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			emit(cfg, Event{Phase: "holding_done", Tunnels: n, Opened: int(opened)})
			res.Unfinished = opened
			return nil
		}
	} else {
		emit(cfg, Event{Phase: "holding", Tunnels: n, Opened: 0})
		select {
		case <-time.After(cfg.Hold):
		case <-ctx.Done():
			res.Unfinished = opened
			return nil
		}
	}
	emit(cfg, Event{Phase: "probing", Tunnels: n, Opened: int(opened)})

	// Probe every idle tunnel once.
	probeErrs := make([]Errors, n)
	probeHist := make([]Histogram, n)
	probeOK := make([]bool, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			conn := conns[idx]
			if conn == nil {
				return
			}
			start := time.Now()
			payload := make([]byte, cfg.ProbeSize)
			fillPayload(payload, seedFor(cfg.Seed, int64(idx))^0x51ed270b)
			_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
			if err := writeAll(conn, payload); err != nil {
				probeErrs[idx].add(errorKind(err, "write"))
				cs.remove(conn)
				_ = conn.Close()
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				kind := errorKind(err, "body")
				if err == io.EOF || err == io.ErrUnexpectedEOF {
					kind = "short_body"
				}
				probeErrs[idx].add(kind)
				cs.remove(conn)
				_ = conn.Close()
				return
			}
			cs.remove(conn)
			_ = conn.Close()
			if !bytes.Equal(got, payload) {
				probeErrs[idx].add("bad_hash")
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
	res.Errors.mergeErrors(probeErrs)
	var hist Histogram
	for i := range probeHist {
		hist.Merge(&probeHist[i])
	}
	res.Latency = hist.Summary()
	res.DurationSeconds = cfg.Hold.Seconds()
	emit(cfg, Event{Phase: "probed", Tunnels: n, Opened: int(opened), Probed: int(probed)})
	return nil
}

// mergeErrors adds each per-tunnel error bucket to e.
func (e *Errors) mergeErrors(list []Errors) {
	for i := range list {
		e.merge(list[i])
	}
}
