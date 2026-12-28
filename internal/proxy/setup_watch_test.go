//go:build linux || darwin

package proxy

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestSetupContextEnds(t *testing.T) {
	const limit = 120 * time.Millisecond
	for name, c := range map[string]struct {
		limit    time.Duration
		act      func(client net.Conn, force context.CancelFunc)
		want     error
		gone     bool
		from, to time.Duration
	}{
		"client aborts":   {time.Minute, func(client net.Conn, _ context.CancelFunc) { resetConn(client) }, context.Canceled, true, 0, 4 * setupLookInterval},
		"limit":           {limit, func(net.Conn, context.CancelFunc) {}, context.DeadlineExceeded, false, limit, limit + 3*setupLookInterval},
		"end of the time": {0, func(_ net.Conn, force context.CancelFunc) { force() }, context.Canceled, true, 0, 4 * setupLookInterval},
	} {
		t.Run(name, func(t *testing.T) {
			client, conn := newTunnelTestTCPPair(t)
			force, cancel := context.WithCancel(t.Context())
			defer cancel()
			start := time.Now()
			ctx := newSetupContext(force, conn, c.limit)
			defer ctx.end()
			called := make(chan struct{})
			ctx.AfterFunc(func() { close(called) })
			stopped := ctx.AfterFunc(func() { t.Error("a stopped function ran") })
			if !stopped() || stopped() {
				t.Error("stop must report true once")
			}
			child, release := context.WithCancel(ctx)
			defer release()
			if ctx.Err() != nil {
				t.Fatalf("ended at once: %v", ctx.Err())
			}
			c.act(client, cancel)
			waitForDone(t, called)
			waitForDone(t, child.Done())
			if took := time.Since(start); took < c.from || took > c.to {
				t.Errorf("ended after %v, want %v to %v", took, c.from, c.to)
			}
			if !errors.Is(ctx.Err(), c.want) || ctx.gone() != c.gone {
				t.Errorf("ended with %v, gone %v", ctx.Err(), ctx.gone())
			}
			select {
			case <-ctx.Done():
			default:
				t.Error("Done is open after the end")
			}
		})
	}
}

// TestSetupContextIgnoresClientEnd checks that a client which has ended its
// sending keeps its set-up, and that the limit is off once there is an answer.
func TestSetupContextIgnoresClientEnd(t *testing.T) {
	client, conn := newTunnelTestTCPPair(t)
	ctx := newSetupContext(context.Background(), conn, setupLookInterval)
	ctx.answered()
	_ = closeWrite(client)
	time.Sleep(4 * setupLookInterval)
	if err := ctx.Err(); err != nil {
		t.Errorf("the set-up ended with %v", err)
	}
	ctx.end()
	for deadline := time.Now().Add(rawIOTimeout); ; time.Sleep(setupLookInterval) {
		setups.mu.Lock()
		running, listed := setups.running, setups.head
		setups.mu.Unlock()
		if !running && listed == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("still watching %p", listed)
		}
	}
}

// TestDialPlainLimits checks that a connect call without an answer ends at the
// dialer's limit, or at once when the client aborts.
func TestDialPlainLimits(t *testing.T) {
	// A listener with a full queue drops further connection attempts.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(fd) }()
	if err := errors.Join(syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}), syscall.Listen(fd, 1)); err != nil {
		t.Fatal(err)
	}
	name, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	addr := (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: name.(*syscall.SockaddrInet4).Port}).String()
	full := false
	for range 8 {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			full = true
			break
		}
		defer func() { _ = conn.Close() }()
	}
	if !full {
		t.Skip("the listen queue takes every connection")
	}

	client, conn := newTunnelTestTCPPair(t)
	ctx := newSetupContext(context.Background(), conn, time.Minute)
	defer ctx.end()
	start := time.Now()
	const limit = 200 * time.Millisecond
	_, err = dialPlain(ctx, NewTCPDialer(limit), addr)
	if took := time.Since(start); !isTimeoutError(err) || dialError(err, addr) != errConnectionTimeout || took < limit || took > 5*limit {
		t.Errorf("dial ended after %v with %v", took, err)
	}
	time.AfterFunc(20*time.Millisecond, func() { resetConn(client) })
	start = time.Now()
	_, err = dialPlain(ctx, NewTCPDialer(time.Minute), addr)
	if took := time.Since(start); err == nil || !ctx.gone() || took > rawIOTimeout {
		t.Errorf("after an abort the dial ended after %v with %v", took, err)
	}
}
