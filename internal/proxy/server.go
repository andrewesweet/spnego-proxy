package proxy

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"time"
)

// Accept-error retry schedule mirrors net/http.Server.Serve.
const (
	acceptBackoffInitial = 5 * time.Millisecond
	acceptBackoffMax     = time.Second
)

type acceptBackoff struct{ delay time.Duration }

func (b *acceptBackoff) next() time.Duration {
	if b.delay == 0 {
		b.delay = acceptBackoffInitial
	} else if b.delay *= 2; b.delay > acceptBackoffMax {
		b.delay = acceptBackoffMax
	}
	return b.delay
}

func (b *acceptBackoff) reset() { b.delay = 0 }

type sessionSlots chan struct{}

func newSessionSlots(limit int) sessionSlots {
	if limit <= 0 {
		return nil
	}
	return make(sessionSlots, limit)
}

func (s sessionSlots) acquire(ctx context.Context) bool {
	if s == nil {
		return true
	}
	select {
	case s <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s sessionSlots) plenty() bool { return 4*(cap(s)-len(s)) >= cap(s) }

func (s sessionSlots) release() {
	if s != nil {
		<-s
	}
}

// Serve runs the accept loop until ctx is cancelled, then drains in-flight connections.
func Serve(ctx context.Context, l net.Listener, cfg Config, drainTimeout time.Duration) {
	var tunnels sync.RWMutex
	force, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg.force = force
	cfg.tunnels = &tunnels
	slots := newSessionSlots(cfg.MaxConns)
	cfg.patient = func() bool { return drainTimeout >= shortDrain && ctx.Err() == nil && slots.plenty() }
	accepted := make(chan *sync.WaitGroup, 1)
	go func() { accepted <- acceptClients(ctx, l, cfg, slots) }()

	<-ctx.Done()
	deadline := time.NewTimer(drainTimeout)
	defer deadline.Stop()
	slog.Info("shutting down, draining connections...")
	_ = l.Close()
	clients := <-accepted

	done := make(chan struct{})
	go func() { clients.Wait(); close(done) }()
	select {
	case <-done:
		slog.Info("all connections drained")
	case <-deadline.C:
		cancel()
		slog.Warn("drain timeout exceeded, forcing exit")
		tunnels.Lock()
		tunnels.Unlock()
	}
}

// acceptClients gives its WaitGroup away only at its end, because a WaitGroup
// must not grow from zero during Wait.
func acceptClients(ctx context.Context, l net.Listener, cfg Config, slots sessionSlots) *sync.WaitGroup {
	var wg sync.WaitGroup
	var waiting sessionSlots
	if slots != nil {
		waiting = newSessionSlots(maxWaitingClients)
	}
	var backoff acceptBackoff
	for {
		if !waiting.acquire(ctx) {
			return &wg
		}
		conn, err := l.Accept()
		if err != nil {
			waiting.release()
			select {
			case <-ctx.Done():
				return &wg
			default:
			}
			delay := backoff.next()
			slog.Error("accept error", "error", err, "retry_in", delay)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return &wg
			case <-timer.C:
			}
			continue
		}
		backoff.reset()
		taken := time.Now()
		wg.Go(func() {
			if !admitClient(ctx, conn, cfg, slots, waiting, taken) {
				return
			}
			t := serveClient(ctx, conn, cfg)
			if t == nil {
				slots.release()
				return
			}
			wg.Go(func() {
				defer cfg.tunnels.RUnlock()
				defer slots.release()
				t.run()
			})
		})
	}
}

const (
	placeWait         = 3 * time.Second
	shortDrain        = time.Second
	maxWaitingClients = 64
)

func admitClient(ctx context.Context, conn net.Conn, cfg Config, slots, waiting sessionSlots, taken time.Time) bool {
	defer waiting.release()
	if slots == nil {
		return true
	}
	if len(cfg.AllowedIPs) > 0 && !ipAllowed(net.ParseIP(extractHost(conn.RemoteAddr().String())), cfg.AllowedIPs) {
		slog.Warn("client IP not in allowlist", "client_addr", conn.RemoteAddr())
		writeHTTPError(conn, nil, errClientDenied)
	} else {
		wait, stop := context.WithDeadline(ctx, taken.Add(placeWait))
		defer stop()
		if slots.acquire(wait) {
			if ctx.Err() == nil {
				return true
			}
			slots.release()
		}
		if ctx.Err() != nil {
			_ = conn.Close()
			return false
		}
		_, _ = conn.Write([]byte("HTTP/1.1 503 Service Unavailable\r\nProxy-Status: spnego-proxy; error=proxy_internal_response\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	}
	finishClientConn(cfg.force, conn)
	_ = conn.Close()
	return false
}
