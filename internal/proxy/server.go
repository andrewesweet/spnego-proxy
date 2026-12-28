package proxy

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"time"
)

// Accept-error retry schedule, mirroring net/http.Server.Serve: the first
// error waits 5ms and each further error doubles the wait, up to 1s. A
// successful Accept resets the wait. Without the wait a persistent error such
// as EMFILE (too many open files) spins the loop on a CPU core and writes one
// log line per attempt.
const (
	acceptBackoffInitial = 5 * time.Millisecond
	acceptBackoffMax     = time.Second
)

// acceptBackoff computes how long the accept loop waits before retrying after
// an error.
type acceptBackoff struct{ delay time.Duration }

// next starts at acceptBackoffInitial, then doubles the previous wait on each
// call, capped at acceptBackoffMax.
func (b *acceptBackoff) next() time.Duration {
	if b.delay == 0 {
		b.delay = acceptBackoffInitial
	} else if b.delay *= 2; b.delay > acceptBackoffMax {
		b.delay = acceptBackoffMax
	}
	return b.delay
}

// reset restores the initial wait after a successful Accept.
func (b *acceptBackoff) reset() { b.delay = 0 }

// sessionSlots bounds how many client sessions run at once. A nil value sets
// no limit.
type sessionSlots chan struct{}

func newSessionSlots(limit int) sessionSlots {
	if limit <= 0 {
		return nil
	}
	return make(sessionSlots, limit)
}

// acquire waits for a free slot. It reports false when ctx ends first.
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

// acquireNow takes a slot if one is free and nobody waits for it.
func (s sessionSlots) acquireNow() bool {
	if s == nil {
		return true
	}
	select {
	case s <- struct{}{}:
		return true
	default:
		return false
	}
}

// release frees a slot taken by acquire.
func (s sessionSlots) release() {
	if s != nil {
		<-s
	}
}

// Serve runs the accept loop until ctx is cancelled, then drains in-flight
// connections. On cancellation the listener is closed and the function waits
// up to drainTimeout for active session goroutines to finish before
// returning.
//
// Reserve a waiting place before Accept. It is returned immediately on
// promotion to a served session, or after the refusal has drained.
func Serve(ctx context.Context, l net.Listener, cfg Config, drainTimeout time.Duration) {
	var wg sync.WaitGroup
	// A committed tunnel holds a read lock through its final log line.
	// At D wait only for these coordinators to apply the forced close,
	// never for an unrelated HTTP handler still waiting on an origin.
	var tunnels sync.RWMutex
	slots := newSessionSlots(cfg.MaxConns)
	var waiting sessionSlots
	if slots != nil {
		waiting = newSessionSlots(64)
	}
	force, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg.force = force
	cfg.tunnels = &tunnels
	_, cfg.clientKeepAlive = l.(keepAliveListener)
	direct := newDirectListener(l, &cfg)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		var backoff acceptBackoff
		for {
			if !waiting.acquire(ctx) {
				return
			}
			var conn net.Conn
			var client *directClient
			var err error
			if direct != nil {
				client, err = direct.accept()
			} else {
				conn, err = l.Accept()
			}
			if err != nil {
				waiting.release()
				select {
				case <-ctx.Done():
					return
				default:
				}
				delay := backoff.next()
				slog.Error("accept error", "error", err, "retry_in", delay)
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				continue
			}
			backoff.reset()
			taken := time.Now()
			if client != nil && slots.acquireNow() {
				wg.Add(1)
				if client.join(ctx, &cfg, func() {
					slots.release()
					wg.Done()
				}) {
					waiting.release()
					continue
				}
				slots.release()
				wg.Done()
			}
			wg.Go(func() {
				if client != nil {
					var err error
					if conn, err = client.netConn(&cfg); err != nil {
						slog.Error("failed to take over a client connection", "error", err)
						waiting.release()
						return
					}
				}
				if !admitClient(ctx, conn, cfg, slots, waiting, taken) {
					return
				}
				t := serveClient(ctx, conn, cfg)
				if t == nil {
					slots.release()
					return
				}
				// A tunnel that an event loop takes needs no goroutine. For
				// another one a new goroutine starts with a small stack, and
				// this one's goes back. wg cannot reach zero in between.
				wg.Add(1)
				tunnelMemory.changed()
				done := func() {
					slots.release()
					wg.Done()
				}
				if !t.joinLoop(done) {
					go t.serveAlone(done)
				}
			})
		}
	}()

	<-ctx.Done()
	deadline := time.NewTimer(drainTimeout)
	defer deadline.Stop()
	slog.Info("shutting down, draining connections...")
	_ = l.Close()
	if direct != nil {
		_ = direct.Close()
	}
	// Wait for the accept loop to observe the closed listener and stop
	// before draining: this guarantees no further wg.Go can race with the
	// wg.Wait below (a sync.WaitGroup add concurrent with Wait is a misuse).
	<-acceptDone

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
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

const placeWait = 3 * time.Second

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
		// No request is read while waiting. A zero-length answer works
		// for HEAD and for clients that have yet to send a method.
		_, _ = conn.Write([]byte("HTTP/1.1 503 Service Unavailable\r\nProxy-Status: spnego-proxy; error=proxy_internal_response\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	}
	finishClientConn(cfg.force, conn)
	_ = conn.Close()
	return false
}
