package proxy

import (
	"io"
	"net"
	"net/http"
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
	return int(int32(room)), unsent //nolint:gosec // the kernel gives 32 bits
}

func TestSendRoomFollowsTheClient(t *testing.T) {
	_, conn := tcpPair(t)
	defer conn.Close() //nolint:errcheck // nothing was sent
	r := newSendRoom(conn)
	const bound, free = leastSendRoom, -1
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
		t.Errorf("after the answer the limit is %d, want none", got)
	}
}

func TestSlowClientHoldsLittle(t *testing.T) {
	const body = 16 << 20
	for name, relay := range map[string]func(client, server *net.TCPConn) error{
		"spliced": func(client, server *net.TCPConn) error {
			left, err := spliceBody(client, server, body, 0, newSendRoom(client))
			if err == nil && left > 0 {
				err = io.ErrUnexpectedEOF
			}
			return err
		},
		"copied": func(client, server *net.TCPConn) error {
			return relayResponse(client, &http.Response{
				StatusCode: http.StatusOK, ProtoMajor: 1, ProtoMinor: 0, Header: http.Header{}, ContentLength: body,
				Body: io.NopCloser(server), Request: &http.Request{Method: http.MethodGet, ProtoMajor: 1, ProtoMinor: 1},
			}, newResponseConn(server, 0))
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, near := tcpPair(t)
			server, far := tcpPair(t)
			defer near.Close() //nolint:errcheck // the test has read all of it
			defer far.Close()  //nolint:errcheck // the test has read all of it
			if err := client.(*net.TCPConn).SetReadBuffer(16 << 10); err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = server.Write(make([]byte, body)) }()
			done := make(chan error, 1)
			go func() { done <- relay(near, far) }()
			part, most := make([]byte, 8<<10), 0
			for range 20 {
				if _, err := io.ReadFull(client, part); err != nil {
					t.Fatal(err)
				}
				time.Sleep(20 * time.Millisecond)
				_, unsent := unsentRoom(t, near)
				most = max(most, unsent)
			}
			if limit := spliceBodySize + 2*leastSendRoom; most == 0 || most > limit {
				t.Errorf("up to %d bytes wait in the socket, want at most %d", most, limit)
			}
			_ = near.SetWriteDeadline(time.Now())
			if err := <-done; !isTimeoutError(err) {
				t.Errorf("the answer ended with %v", err)
			}
		})
	}
}
