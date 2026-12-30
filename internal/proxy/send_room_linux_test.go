package proxy

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func unsentRoom(t *testing.T, conn net.Conn) (room, unsent int) {
	t.Helper()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var errRoom, errUnsent error
	if err := raw.Control(func(fd uintptr) {
		room, errRoom = unix.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT)
		unsent, errUnsent = unix.IoctlGetInt(int(fd), unix.SIOCOUTQNSD)
	}); err != nil || errRoom != nil || errUnsent != nil {
		t.Fatal(err, errRoom, errUnsent)
	}
	return room, unsent
}

func setUnsentRoom(t *testing.T, conn *net.TCPConn, room int32) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Control(func(fd uintptr) {
		if errno := socketOption(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, room); errno != 0 {
			t.Error(errno)
		}
	}); err != nil {
		t.Fatal(err)
	}
}

func bufferHeld(t *testing.T, conn net.Conn) (held bool, waiting int) {
	t.Helper()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var lock int
	var errLock, errWaiting error
	if err := raw.Control(func(fd uintptr) {
		lock, errLock = unix.GetsockoptInt(int(fd), syscall.SOL_SOCKET, unix.SO_BUF_LOCK)
		waiting, errWaiting = unix.IoctlGetInt(int(fd), unix.SIOCINQ)
	}); err != nil || errWaiting != nil {
		t.Fatal(err, errWaiting)
	}
	if errLock != nil {
		t.Skip("this kernel cannot hold a receive buffer")
	}
	return lock&unix.SOCK_RCVBUF_LOCK != 0, waiting
}

func TestSendRoomFollowsTheClient(t *testing.T) {
	_, conn := tcpPair(t)
	defer conn.Close() //nolint:errcheck // nothing was sent
	_, far := tcpPair(t)
	defer far.Close() //nolint:errcheck // nothing was sent
	server := newResponseConn(far, 0)
	r := newSendRoom(conn, server)
	const bound, free = leastSendRoom, 300_000
	setUnsentRoom(t, conn, free)
	for _, step := range []struct {
		name string
		part int
		took time.Duration
		want int
		held bool
	}{
		{"half a first part", quickPart / 2, 0, free, true},
		{"a first part that is sent", quickPart / 2, 0, free, false},
		{"a slow part", spliceBodySize, 2 * slowTake, bound, true},
		{"a part at a middling speed", quickPart, (quickTake + slowTake) / 2, bound, true},
		{"half a part", quickPart / 2, 0, bound, true},
		{"a part whose halves were quick and slow", quickPart / 2, 2 * slowTake, bound, true},
		{"a quick part", quickPart, quickTake / 2, free, false},
		{"a middling part without a bound", spliceBodySize, (quickTake + slowTake) / 2, free, false},
		{"a slow part without a bound", spliceBodySize, 2 * slowTake, bound, true},
	} {
		r.wrote(step.part, time.Now().Add(-step.took))
		if got, _ := unsentRoom(t, conn); got != step.want {
			t.Errorf("after %s the limit is %d, want %d", step.name, got, step.want)
		}
		if held, _ := bufferHeld(t, far); held != step.held {
			t.Errorf("after %s the receive buffer is held: %v", step.name, held)
		}
	}
	r.end()
	if got, _ := unsentRoom(t, conn); got != free {
		t.Errorf("after the answer the limit is %d, want %d", got, free)
	}
	if held, _ := bufferHeld(t, far); held {
		t.Error("after the answer the receive buffer is still held")
	}
	newSendRoom(conn, server)
	if held, _ := bufferHeld(t, far); held {
		t.Error("the next answer to a quick client holds the receive buffer again")
	}
}

func TestClientThatSendsLetsGoOfBoth(t *testing.T) {
	client, conn := tcpPair(t)
	_, far := tcpPair(t)
	defer conn.Close() //nolint:errcheck // nothing was sent
	defer far.Close()  //nolint:errcheck // nothing was sent
	r := newSendRoom(conn, newResponseConn(far, 0))
	defer r.end()
	r.limit(true)
	room, _ := unsentRoom(t, conn)
	held, _ := bufferHeld(t, far)
	if room != leastSendRoom || !held {
		t.Fatal("no bound for a slow client")
	}
	if _, err := io.WriteString(client, "x"); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(rawIOTimeout); held; time.Sleep(time.Millisecond) {
		held, _ = bufferHeld(t, far)
		if time.Now().After(end) {
			t.Fatal("the socket from the server is still held")
		}
	}
	if room, _ := unsentRoom(t, conn); room == leastSendRoom {
		t.Error("the bound still stands")
	}
}

func TestStoppedClientLetsTheServerGoBeforeTheBound(t *testing.T) {
	client, conn := tcpPair(t)
	_, far := tcpPair(t)
	defer conn.Close() //nolint:errcheck // the client reads nothing
	defer far.Close()  //nolint:errcheck // nothing was sent
	if err := client.(*net.TCPConn).SetReadBuffer(16 << 10); err != nil {
		t.Fatal(err)
	}
	r := newSendRoom(conn, newResponseConn(far, 0))
	defer r.end()
	if held, _ := bufferHeld(t, far); !held {
		t.Fatal("the socket from the server is not held at the start")
	}
	go func() { _, _ = conn.Write(make([]byte, 1<<20)) }()
	for end := time.Now().Add(rawIOTimeout); ; time.Sleep(100 * time.Millisecond) {
		r.mu.Lock()
		r.since = r.since.Add(-standsFor)
		r.mu.Unlock()
		if held, _ := bufferHeld(t, far); !held {
			return
		}
		if time.Now().After(end) {
			t.Fatal("the socket from the server is still held")
		}
	}
}

func TestLettingGoKeepsTheReadDeadline(t *testing.T) {
	_, conn := tcpPair(t)
	server, _ := tcpPair(t)
	defer conn.Close() //nolint:errcheck // nothing was sent
	direct := newDirectConn(server)
	r := newSendRoom(conn, newResponseConn(direct, 0))
	src := plainConn(direct)
	_ = src.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	stop := time.AfterFunc(rawIOTimeout, func() { _ = server.Close() })
	defer stop.Stop()
	r.end()
	if _, err := src.Read(make([]byte, 1)); !isTimeoutError(err) {
		t.Errorf("the wait for the server ended with %v, want a timeout", err)
	}
}

func TestHoldKeepsTheLocksOfTheDialer(t *testing.T) {
	_, conn := tcpPair(t)
	_, far := tcpPair(t)
	defer conn.Close() //nolint:errcheck // nothing was sent
	defer far.Close()  //nolint:errcheck // nothing was sent
	if err := far.SetReadBuffer(64 << 10); err != nil {
		t.Fatal(err)
	}
	r := newSendRoom(conn, newResponseConn(far, 0))
	r.end()
	if held, _ := bufferHeld(t, far); !held {
		t.Error("the receive buffer that the dialer chose may grow now")
	}
}

func TestFarServerMayFillItsWindow(t *testing.T) {
	_, conn := tcpPair(t)
	defer conn.Close() //nolint:errcheck // nothing was sent
	_, far := tcpPair(t)
	defer far.Close() //nolint:errcheck // nothing was sent
	r := newSendRoom(conn, newResponseConn(&upstreamTLSConn{transport: &tunnelConn{Conn: far}}, 0))
	if held, _ := bufferHeld(t, far); !held {
		t.Error("the receive buffer of a TLS connection is not held")
	}
	r.wrote(1, time.Now())
	r.wroteAt = r.wroteAt.Add(-2 * farServer)
	r.wrote(1, time.Now())
	if held, _ := bufferHeld(t, far); held {
		t.Error("the receive buffer is held, but the proxy waits for the server")
	}
}

func TestSlowClientHoldsLittle(t *testing.T) {
	const body = 16 << 20
	fast := func(client net.Conn, server *responseConn) bool {
		return (&ClientSession{conn: client, proxyConn: server}).finishFastResponse(nil, body, false)
	}
	for name, relay := range map[string]func(client net.Conn, server *net.TCPConn) bool{
		"spliced": func(client net.Conn, server *net.TCPConn) bool { return fast(client, newResponseConn(server, 0)) },
		"not spliced": func(client net.Conn, server *net.TCPConn) bool {
			return fast(client, newResponseConn(struct{ net.Conn }{server}, 0))
		},
		"on the general path": func(client net.Conn, server *net.TCPConn) bool {
			return relayResponse(client, largeAnswer(server, body, http.NoBody), newResponseConn(server, 0)) == nil //nolint:bodyclose // it holds no connection
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, near := tcpPair(t)
			server, far := tcpPair(t)
			own, _ := unsentRoom(t, near)
			defer near.Close() //nolint:errcheck // the test has read all of it
			defer far.Close()  //nolint:errcheck // the test has read all of it
			if err := client.(*net.TCPConn).SetReadBuffer(16 << 10); err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = server.Write(make([]byte, body)) }()
			done := make(chan bool, 1)
			go func() { done <- relay(near, far) }()
			part, most, room, mostWaiting, held := make([]byte, 8<<10), 0, 0, 0, false
			for range 20 {
				if _, err := io.ReadFull(client, part); err != nil {
					t.Fatal(err)
				}
				time.Sleep(20 * time.Millisecond)
				var unsent int
				room, unsent = unsentRoom(t, near)
				most = max(most, unsent)
				var waiting int
				held, waiting = bufferHeld(t, far)
				mostWaiting = max(mostWaiting, waiting)
			}
			if limit := spliceBodySize + 2*leastSendRoom; most == 0 || most > limit {
				t.Errorf("up to %d bytes wait in the socket, want at most %d", most, limit)
			}
			if room != leastSendRoom {
				t.Errorf("the socket takes bytes below %d unsent, want %d", room, leastSendRoom)
			}
			if name != "not spliced" && (!held || mostWaiting > quickPart) { // its connection hides the socket
				t.Errorf("the receive buffer is held: %v, with up to %d bytes", held, mostWaiting)
			}
			_ = near.SetWriteDeadline(time.Now())
			if <-done {
				t.Error("the answer is complete, but the client did not read it")
			}
			if room, _ := unsentRoom(t, near); room != own {
				t.Errorf("after the answer the limit is %d, want %d", room, own)
			}
			if held, _ := bufferHeld(t, far); held {
				t.Error("after the answer the receive buffer is still held")
			}
		})
	}
}

func largeAnswer(body io.Reader, length int64, sent io.ReadCloser) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK, ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, ContentLength: length, Body: io.NopCloser(body),
		Request: &http.Request{Method: http.MethodPost, ProtoMajor: 1, ProtoMinor: 1, Body: sent},
	}
}

func TestAnswersWithoutABound(t *testing.T) {
	const body = 512 << 10
	for name, request := range map[string]*http.Request{
		"beside an upload":    {Method: http.MethodPost, ProtoMajor: 1, ProtoMinor: 1, Body: io.NopCloser(strings.NewReader("the client still sends this"))},
		"refusal of a tunnel": {Method: http.MethodConnect, ProtoMajor: 1, ProtoMinor: 1, Body: http.NoBody},
	} {
		t.Run(name, func(t *testing.T) {
			client, near := tcpPair(t)
			defer near.Close() //nolint:errcheck // nobody reads the answer
			if err := client.(*net.TCPConn).SetReadBuffer(16 << 10); err != nil {
				t.Fatal(err)
			}
			_ = near.SetWriteDeadline(time.Now().Add(rawIOTimeout))
			answer := largeAnswer(bytes.NewReader(make([]byte, body)), body, nil) //nolint:bodyclose // it holds no connection
			answer.Request = request
			if err := relayResponse(near, answer, newResponseConn(nil, 0)); err != nil {
				t.Errorf("the answer waits for a client that does not read yet: %v", err)
			}
		})
	}
}
