//go:build linux || darwin

package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"syscall"
	"testing"
	"testing/synctest"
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
	ctx.hasAnswer()
	_ = closeWrite(client)
	time.Sleep(4 * setupLookInterval)
	if err := ctx.Err(); err != nil {
		t.Errorf("the set-up ended with %v", err)
	}
	if deadline, ok := ctx.Deadline(); !ok || deadline.IsZero() {
		t.Error("the answer has changed the deadline")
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

// TestSetupContextLimitIsExact checks that a set-up cannot be settled after its
// limit, although the watch of another one is asleep, and that its functions run
// soon after the limit.
func TestSetupContextLimitIsExact(t *testing.T) {
	_, other := newTunnelTestTCPPair(t)
	first := newSetupContext(context.Background(), other, time.Minute)
	defer first.end()
	_, conn := newTunnelTestTCPPair(t)
	const limit = 5 * time.Millisecond
	for range 10 {
		time.Sleep(setupLookInterval / 4)
		ctx := newSetupContext(context.Background(), conn, limit)
		called := make(chan time.Time, 1)
		stop := ctx.AfterFunc(func() { called <- time.Now() })
		deadline, _ := ctx.Deadline()
		at := <-called
		if late := at.Sub(deadline); late < 0 || late > setupLookInterval/2 {
			t.Errorf("the function ran %v after the limit", late)
		}
		if stop() {
			t.Error("stop reports true after the function ran")
		}
		ctx.end()

		// Without the watch only the caller's own look is left.
		ctx = newSetupContext(context.Background(), conn, limit)
		setups.remove(ctx)
		stop = ctx.AfterFunc(func() {})
		time.Sleep(2 * limit)
		if stop() || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Errorf("settled after the limit, Err is %v", ctx.Err())
		}
		ctx.end()
	}
}

// TestSetupWatchWakesForAnEarlierLimit does the same with a controlled clock. The
// watch has just gone to sleep when a setup with a limit before its next look
// arrives, and it must be up at that limit and not later.
func TestSetupWatchWakesForAnEarlierLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &setupWatch{wake: make(chan struct{}, 1)}
		_, conn := net.Pipe()
		add := func(limit time.Duration) (*setupContext, <-chan time.Time) {
			c := &setupContext{parent: context.Background(), client: conn, deadline: time.Now().Add(limit)}
			ended := make(chan time.Time, 1)
			c.AfterFunc(func() { ended <- time.Now() })
			w.add(c)
			return c, ended
		}
		long, _ := add(time.Minute)
		synctest.Wait() // the watch sleeps for setupLookInterval
		time.Sleep(time.Millisecond)
		short, ended := add(7 * time.Millisecond)
		if late := (<-ended).Sub(short.deadline); late != 0 {
			t.Errorf("the setup ended %v after its limit", late)
		}
		if err := long.Err(); err != nil {
			t.Errorf("the other setup ended with %v", err)
		}
		w.remove(short)
		w.remove(long)
		time.Sleep(setupLookInterval)
	})
}

// TestNoTunnelAfterTheSetupLimit has a server that agrees only when the limit is
// over. It sees the request after the setup has begun, so its own wait is enough
// for that. Another setup keeps the watch asleep.
func TestNoTunnelAfterTheSetupLimit(t *testing.T) {
	const limit = 5 * time.Millisecond
	_, other := newTunnelTestTCPPair(t)
	first := newSetupContext(context.Background(), other, time.Minute)
	defer first.end()
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
			time.Sleep(limit)
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
			_, _ = io.Copy(io.Discard, conn)
		}
	})
	cfg := defaultTestConfig(upstream.Addr(), &stubTokenProvider{token: "test-token"})
	cfg.TunnelSetupTimeout = limit
	addr, _, _ := startServeForTest(t, cfg, time.Second)
	for i := range 20 {
		fields := ""
		if i%2 == 1 {
			fields = "Connection: x-general\r\n" // not for the fast path
		}
		client := dialRawClient(t, addr)
		if _, err := io.WriteString(client, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n"+fields+"\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusGatewayTimeout {
			t.Errorf("round %d: status %d after the limit", i, resp.StatusCode)
		}
		_ = client.Close()
	}
}

// fullListener returns the address of a server that completes no connection.
func fullListener(t *testing.T) string {
	t.Helper()
	// A listener with a full queue drops further connection attempts.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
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
		t.Cleanup(func() { _ = conn.Close() })
	}
	if !full {
		t.Skip("the listen queue takes every connection")
	}
	return addr
}

// TestDialPlainLimits checks that a connect call without an answer ends at the
// dialer's limit, or at once when the client aborts.
func TestDialPlainLimits(t *testing.T) {
	addr := fullListener(t)
	client, conn := newTunnelTestTCPPair(t)
	ctx := newSetupContext(context.Background(), conn, time.Minute)
	defer ctx.end()
	start := time.Now()
	const limit = 200 * time.Millisecond
	_, err := dialPlain(ctx, NewTCPDialer(limit), addr)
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
