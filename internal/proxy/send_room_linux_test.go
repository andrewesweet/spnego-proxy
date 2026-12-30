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

func TestSendRoomFollowsTheClient(t *testing.T) {
	_, conn := tcpPair(t)
	defer conn.Close() //nolint:errcheck // nothing was sent
	r := newSendRoom(conn)
	const bound, free = leastSendRoom, 300_000
	setUnsentRoom(t, conn, free)
	for _, step := range []struct {
		name string
		part int
		took time.Duration
		want int
	}{
		{"a first part that is sent", quickPart, 0, free},
		{"a slow part", spliceBodySize, 2 * slowTake, bound},
		{"a part at a middling speed", quickPart, (quickTake + slowTake) / 2, bound},
		{"half a part", quickPart / 2, 0, bound},
		{"a part whose halves were quick and slow", quickPart / 2, 2 * slowTake, bound},
		{"a quick part", quickPart, quickTake / 2, free},
		{"a middling part without a bound", spliceBodySize, (quickTake + slowTake) / 2, free},
		{"a slow part without a bound", spliceBodySize, 2 * slowTake, bound},
	} {
		r.wrote(step.part, step.took)
		if got, _ := unsentRoom(t, conn); got != step.want {
			t.Errorf("after %s the limit is %d, want %d", step.name, got, step.want)
		}
	}
	r.limit(false)
	if got, _ := unsentRoom(t, conn); got != free {
		t.Errorf("after the answer the limit is %d, want %d", got, free)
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
			part, most, room := make([]byte, 8<<10), 0, 0
			for range 20 {
				if _, err := io.ReadFull(client, part); err != nil {
					t.Fatal(err)
				}
				time.Sleep(20 * time.Millisecond)
				var unsent int
				room, unsent = unsentRoom(t, near)
				most = max(most, unsent)
			}
			if limit := spliceBodySize + 2*leastSendRoom; most == 0 || most > limit {
				t.Errorf("up to %d bytes wait in the socket, want at most %d", most, limit)
			}
			if room != leastSendRoom {
				t.Errorf("the socket takes bytes below %d unsent, want %d", room, leastSendRoom)
			}
			_ = near.SetWriteDeadline(time.Now())
			if <-done {
				t.Error("the answer is complete, but the client did not read it")
			}
			if room, _ := unsentRoom(t, near); room != own {
				t.Errorf("after the answer the limit is %d, want %d", room, own)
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
			answer := largeAnswer(bytes.NewReader(make([]byte, body)), body, nil)
			answer.Request = request
			if err := relayResponse(near, answer, newResponseConn(nil, 0)); err != nil { //nolint:bodyclose // it holds no connection
				t.Errorf("the answer waits for a client that does not read yet: %v", err)
			}
		})
	}
}
