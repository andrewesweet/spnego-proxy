package proxy

import (
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func newDirectTestPair(t *testing.T) (*directConn, net.Conn) {
	t.Helper()
	conn, peer := newTunnelTestTCPPair(t)
	direct, ok := newDirectConn(conn).(*directConn)
	if !ok {
		t.Fatal("no direct socket calls for a TCP connection")
	}
	return direct, peer
}

// TestDirectConnReadDeadline checks deadlines that stay with the old timer: a
// later one, none at all, and one that another goroutine sets to stop a read.
func TestDirectConnReadDeadline(t *testing.T) {
	conn, peer := newDirectTestPair(t)
	buf := make([]byte, 8)
	const short = 60 * time.Millisecond
	expect := func(what string, from, to time.Duration) {
		t.Helper()
		start := time.Now()
		_, err := conn.Read(buf)
		var ne *net.OpError
		if !isTimeoutError(err) || !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &ne) || ne.Op != "read" {
			t.Fatalf("%s: %v", what, err)
		}
		if took := time.Since(start); took < from || took > to {
			t.Errorf("%s: read ended after %v, want %v to %v", what, took, from, to)
		}
	}
	now := time.Now()
	_ = conn.SetReadDeadline(now.Add(short))
	_ = conn.SetReadDeadline(now.Add(4 * short))
	expect("moved away", 3*short, 20*short)
	expect("passed", 0, short)
	_ = conn.SetReadDeadline(time.Now().Add(time.Minute))
	_ = conn.SetReadDeadline(time.Now().Add(short))
	expect("moved closer", short/2, 10*short)

	_ = conn.SetReadDeadline(time.Now().Add(short))
	_ = conn.SetReadDeadline(time.Time{})
	time.AfterFunc(3*short, func() { _, _ = peer.Write([]byte("late")) })
	if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "late" {
		t.Fatalf("without a deadline: %q, %v", buf[:n], err)
	}
	time.AfterFunc(short, func() { _ = conn.SetReadDeadline(time.Now()) })
	expect("stopped", short/2, 10*short)

	// The poller's own users see the current deadline.
	_ = conn.SetReadDeadline(time.Now().Add(short))
	_ = conn.SetReadDeadline(time.Time{})
	tcp := plainConn(conn)
	time.AfterFunc(3*short, func() { _, _ = peer.Write([]byte("late")) })
	if n, err := tcp.Read(buf); err != nil || string(buf[:n]) != "late" {
		t.Fatalf("below: %q, %v", buf[:n], err)
	}
	_ = tcp.SetReadDeadline(time.Unix(1, 0))
	_ = conn.SetReadDeadline(time.Now().Add(short))
	expect("after a change below", short/2, 10*short)
}

func TestDirectConnEnds(t *testing.T) {
	conn, peer := newDirectTestPair(t)
	resetConn(peer)
	_ = conn.SetReadDeadline(time.Now().Add(rawIOTimeout))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) || !isExpectedCloseError(err) {
		t.Errorf("after a reset: %v", err)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, syscall.EPIPE) {
		t.Errorf("write after a reset: %v", err)
	}
	conn, peer = newDirectTestPair(t)
	_ = closeWrite(peer)
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF { //nolint:errorlint // readers compare it like this
		t.Errorf("after an end: %v", err)
	}
	_ = conn.Close()
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("read after Close: %v", err)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("write after Close: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err == nil {
		t.Error("deadline after Close")
	}
}

// TestDirectConnSendIfSilent checks that a request leaves only on a silent
// connection, also when it is larger than the socket's buffer, and that the
// answer is not missed however early it comes.
func TestDirectConnSendIfSilent(t *testing.T) {
	conn, peer := newDirectTestPair(t)
	go func(peer net.Conn) {
		buf := make([]byte, 64<<10)
		for {
			n, err := peer.Read(buf)
			if err != nil {
				return
			}
			_, _ = peer.Write(buf[:min(n, 1)])
		}
	}(peer)
	buf := make([]byte, 64<<10)
	for i := range 2000 {
		_ = conn.SetReadDeadline(time.Now().Add(rawIOTimeout))
		if sent, _, err := conn.sendIfSilent([]byte("a")); !sent || err != nil {
			t.Fatalf("round %d: sent %v, %v", i, sent, err)
		}
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
	}
	if sent, _, err := conn.sendIfSilent(make([]byte, 1<<20)); !sent || err != nil {
		t.Fatalf("a large request: sent %v, %v", sent, err)
	}

	for name, c := range map[string]struct {
		before func(net.Conn)
		want   error
	}{
		"end":   {func(p net.Conn) { _ = closeWrite(p) }, io.EOF},
		"bytes": {func(p net.Conn) { _, _ = p.Write([]byte("x")) }, errUnsolicitedBytes},
		"reset": {resetConn, syscall.ECONNRESET},
	} {
		conn, peer := newDirectTestPair(t)
		c.before(peer)
		time.Sleep(20 * time.Millisecond)
		if sent, _, err := conn.sendIfSilent([]byte("request")); sent || !errors.Is(err, c.want) {
			t.Errorf("%s: sent %v, %v, want %v", name, sent, err, c.want)
		}
	}

	// The wait ends at the deadline, and the request has been sent.
	conn, peer = newDirectTestPair(t)
	_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if sent, _, err := conn.sendIfSilent([]byte("ask")); !sent || err != nil {
		t.Fatalf("no answer: sent %v, %v", sent, err)
	}
	if _, err := conn.Read(buf); !isTimeoutError(err) {
		t.Errorf("no answer: %v", err)
	}
	if n, err := peer.Read(buf); err != nil || string(buf[:n]) != "ask" {
		t.Errorf("the peer got %q, %v", buf[:n], err)
	}
}

// TestResponseLimitStartsWithRequest checks that a wait inside sendIfSilent
// counts towards the limit for the response and does not come on top of it.
func TestResponseLimitStartsWithRequest(t *testing.T) {
	direct, _ := newDirectTestPair(t)
	const limit = 200 * time.Millisecond
	conn := newResponseConn(direct, limit)
	start := time.Now()
	if sent, err := conn.sendIfSilent([]byte("ask")); !sent || err != nil {
		t.Fatalf("sent %v, %v", sent, err)
	}
	_, err := conn.Read(make([]byte, 1))
	if took := time.Since(start); !errors.Is(err, errResponseTimeout) || took < limit || took > limit*7/4 {
		t.Errorf("%v after %v, want the limit after %v", err, took, limit)
	}
}

// TestResponseLimitStartsAfterBlockedWrite checks that the time in which the
// server takes a request does not count towards the limit for its response.
func TestResponseLimitStartsAfterBlockedWrite(t *testing.T) {
	direct, peer := newDirectTestPair(t)
	const limit = 200 * time.Millisecond
	request := make([]byte, 16<<20) // more than both sockets hold
	conn := newResponseConn(direct, limit)
	go func() {
		time.Sleep(2 * limit)
		if _, err := io.CopyN(io.Discard, peer, int64(len(request))); err == nil {
			time.Sleep(limit / 4)
			_, _ = peer.Write([]byte("answer"))
		}
	}()
	if sent, err := conn.sendIfSilent(request); !sent || err != nil {
		t.Fatalf("sent %v, %v", sent, err)
	}
	buf := make([]byte, 8)
	if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "answer" {
		t.Errorf("got %q, %v", buf[:n], err)
	}
	start := time.Now()
	if _, err := conn.Read(buf); !errors.Is(err, errResponseTimeout) || time.Since(start) < limit*3/4 {
		t.Errorf("silence gave %v after %v", err, time.Since(start))
	}
}
