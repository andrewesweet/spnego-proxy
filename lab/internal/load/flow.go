package load

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bulk"
)

const (
	flowDown = "flow-down:443"
	flowUp   = "flow-up:443"
	flowBoth = "flow-both:443"
)

type flows struct {
	conns          []*net.TCPConn
	early          [][]byte
	stop           atomic.Bool
	stopped        chan struct{}
	sent, received atomic.Int64
	success        atomic.Int64
	wg             sync.WaitGroup
	mu             sync.Mutex
	errs           Errors
	start          time.Time
	seconds        float64
}

func (f *flows) fail(err error, phase string) {
	kind := errorKind(err, phase)
	if errors.Is(err, bulk.ErrFlow) {
		kind = "bad_hash"
	}
	f.mu.Lock()
	f.errs.add(kind)
	f.mu.Unlock()
}

// startFlows opens all tunnels before the first byte flows.
func startFlows(ctx context.Context, cfg *Config, host string) (f *flows, flowing bool) {
	f = &flows{stopped: make(chan struct{})}
	for range cfg.Tunnels {
		conn, err := dialTCP(ctx, cfg.Target, cfg.Timeout)
		if err != nil {
			f.fail(err, "connect")
			continue
		}
		f.conns = append(f.conns, conn.(*net.TCPConn))
	}
	for _, conn := range f.conns {
		setDeadline(conn, cfg.Timeout)
		cr := newConnReader(conn, 64*1024)
		kind := ""
		if err := writeAll(conn, buildConnectRequest(nil, host, cfg.connectToken())); err != nil {
			kind = errorKind(err, "write")
		} else {
			_, kind, _ = readHeaderOnly(cr)
		}
		if kind != "" {
			f.errs.add(kind)
			_ = conn.Close()
		}
		f.early = append(f.early, cr.buf[cr.r:cr.w])
	}
	f.start = time.Now()
	if f.errs.Total() > 0 {
		return f, false
	}
	for i, conn := range f.conns {
		_ = conn.SetDeadline(f.start.Add(cfg.Duration + cfg.Lead + cfg.Timeout))
		var good atomic.Int32
		f.wg.Go(func() {
			var sends sync.WaitGroup
			sends.Go(func() {
				var err error
				if host == flowDown {
					<-f.stopped
					err = bulk.EndFlow(conn, 0)
				} else {
					err = bulk.SendFlow(conn, bulk.FlowSeed(seedFor(cfg.Seed, int64(i))), &f.stop, &f.sent)
				}
				if err != nil {
					f.fail(err, "write")
					return
				}
				good.Add(1)
			})
			if err := bulk.ReceiveFlow(conn, f.early[i], &f.received); err != nil {
				f.fail(err, "body")
				_ = conn.Close()
			} else {
				good.Add(1)
			}
			sends.Wait()
			if good.Load() == 2 {
				f.success.Add(1)
			}
		})
	}
	return f, true
}

// finish ends every flow with its last tag and waits until the other side has it. The time of that is part of the rate.
func (f *flows) finish() {
	f.stop.Store(true)
	close(f.stopped)
	f.wg.Wait()
	f.seconds = time.Since(f.start).Seconds()
	for _, conn := range f.conns {
		_ = conn.Close()
	}
}

func runFlow(ctx context.Context, cfg *Config, res *Result) error {
	emit(cfg, Event{Phase: "measure_start", UnixNano: time.Now().UnixNano()})
	host := flowDown
	switch {
	case cfg.Both:
		host = flowBoth
	case cfg.Upload:
		host = flowUp
	}
	f, flowing := startFlows(ctx, cfg, host)
	if flowing {
		select {
		case <-time.After(cfg.Duration):
		case <-ctx.Done():
		}
	}
	f.finish()
	res.Errors = f.errs
	res.Scheduled = int64(cfg.Tunnels)
	res.TunnelsOpened = int64(len(f.conns))
	res.Success = f.success.Load()
	res.Unfinished = max(0, res.TunnelsOpened-res.Success-res.Errors.Total())
	res.BytesSent, res.BytesReceived = f.sent.Load(), f.received.Load()
	res.DurationSeconds = f.seconds
	res.BytesPerSecond = float64(res.BytesSent+res.BytesReceived) / f.seconds
	return nil
}

// runS1bulk also asks the upstream itself, with a quarter as many requests. Their latency is the part of the lab under the same load.
func runS1bulk(ctx context.Context, cfg *Config, res *Result) error {
	var f *flows
	workers, straight := cfg.Conns, *cfg
	if cfg.Beside != "" {
		straight.Target, straight.DirectToken = cfg.Beside, true
		cfg.apart = cfg.Conns
		workers += max(1, cfg.Conns/4)
		cfg.Rate *= float64(workers) / float64(cfg.Conns)
	}
	worker := func(ctx context.Context, c *Config, cs *connSet, id int, ch <-chan slot, started, completed *atomic.Int64, st *workerStat, readyDone func()) {
		if id >= cfg.Conns {
			c = &straight
		}
		s1Worker(ctx, c, cs, id, ch, started, completed, st, readyDone)
	}
	cfg.preSchedule = func() { f, _ = startFlows(ctx, cfg, flowDown) }
	cfg.postSchedule = func() { f.finish() }
	if err := executeScheduled(ctx, cfg, res, workers, worker); err != nil {
		return err
	}
	res.BulkErrors = f.errs
	res.BulkTunnels = f.success.Load()
	res.BytesReceived = f.received.Load()
	res.BytesPerSecond = float64(res.BytesReceived) / f.seconds
	return nil
}
