package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func tcpPair(t *testing.T) (far, near net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // one connection is enough
	far = dialRawClient(t, l.Addr().String())
	if near, err = l.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = near.Close() })
	return far, near
}

func unsentRoom(t *testing.T, conn net.Conn) (room, unsent int) {
	t.Helper()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var errRoom, errUnsent error
	if err := raw.Control(func(fd uintptr) {
		room, errRoom = unix.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT)
		var n uint32
		n, errUnsent = unix.IoctlGetUint32(int(fd), unix.SIOCOUTQNSD)
		unsent = int(n)
	}); err != nil || errRoom != nil || errUnsent != nil {
		t.Fatal(err, errRoom, errUnsent)
	}
	return room, unsent
}

const ownSendRoom = 1 << 30

func setOwnSendRoom(t *testing.T, conn net.Conn) {
	t.Helper()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var errSet error
	if err := raw.Control(func(fd uintptr) {
		errSet = unix.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, ownSendRoom)
	}); err != nil || errSet != nil {
		t.Fatal(err, errSet)
	}
}

func TestSendRoomFollowsTheClient(t *testing.T) {
	_, conn := tcpPair(t)
	setOwnSendRoom(t, conn)
	r := newSendRoom(conn, -1, &responseConn{})
	const bound, free = leastSendRoom, ownSendRoom
	for _, step := range []struct {
		name string
		part int
		took time.Duration
		want int
	}{
		{"a first part that is sent", quickPart, 2 * slowTake, free},
		{"a slow part", splicePipeSize, 2 * slowTake, bound},
		{"a part at a middling speed", quickPart, (quickTake + slowTake) / 2, bound},
		{"half a part", quickPart / 2, 0, bound},
		{"a part whose halves were quick and slow", quickPart / 2, 2 * slowTake, bound},
		{"a quick part", quickPart, quickTake / 2, free},
		{"a middling part without a bound", splicePipeSize, (quickTake + slowTake) / 2, free},
		{"a slow part without a bound", splicePipeSize, 2 * slowTake, bound},
	} {
		r.wrote(step.part, step.took)
		if got, _ := unsentRoom(t, conn); got != step.want {
			t.Errorf("after %s the limit is %d, want %d", step.name, got, step.want)
		}
		if few := r.size() < splicePipeSize; few != (step.want == bound) {
			t.Errorf("after %s a pipe takes %d bytes", step.name, r.size())
		}
	}
	r.limit(false)
	if got, _ := unsentRoom(t, conn); got != free {
		t.Errorf("after the answer the limit is %d, want %d", got, free)
	}
}

func TestSendRoomLeavesSmallAnswersAlone(t *testing.T) {
	client, conn := tcpPair(t)
	setOwnSendRoom(t, conn)
	if newSendRoom(conn, quickPart-1, &responseConn{}) != nil || newSendRoom(conn, quickPart, &responseConn{}) == nil {
		t.Errorf("an answer has a bound from another length than %d", quickPart)
	}
	if err := client.(*net.TCPConn).SetReadBuffer(16 << 10); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, err := conn.Write(make([]byte, 3*leastSendRoom))
	if _, unsent := unsentRoom(t, conn); unsent <= leastSendRoom {
		t.Skipf("only %d bytes are unsent, %v", unsent, err)
	}
	r := newSendRoom(conn, -1, &responseConn{})
	r.wrote(quickPart-1, 2*slowTake)
	if got, _ := unsentRoom(t, conn); got != ownSendRoom {
		t.Errorf("after less than the first part the limit is %d, want %d", got, ownSendRoom)
	}
	r.wrote(1, 0)
	if got, _ := unsentRoom(t, conn); got != leastSendRoom {
		t.Errorf("after the first part the limit is %d, want %d", got, leastSendRoom)
	}
}

func TestSlowClientHoldsLittle(t *testing.T) {
	fast := func(sent int64) func(client, conn, peer net.Conn) bool {
		return func(client, conn, peer net.Conn) bool {
			s := &ClientSession{conn: conn, ctx: t.Context(), reqReader: newHeadReader(conn), proxyConn: newResponseConn(peer, 0)}
			_, _ = client.Write(make([]byte, sent))
			_, _ = s.reqReader.Peek(int(sent))
			out := []byte("POST / HTTP/1.1\r\n\r\n")
			return s.relayFast(fastRequest{out: &out, bodyLen: sent})
		}
	}
	general := func(method string, sent io.ReadCloser) func(client, conn, peer net.Conn) bool {
		return func(_, conn, peer net.Conn) bool {
			server := newResponseConn(peer, 0)
			req := &http.Request{Method: method, ProtoMajor: 1, ProtoMinor: 1, Body: sent}
			resp, err := server.reader.readResponse(req) //nolint:bodyclose // it reads from the test's own connection
			return err == nil && relayResponse(conn, resp, server) == nil
		}
	}
	const whole = "Content-Length: 16777216\r\n\r\n"
	for _, tc := range []struct {
		name  string
		relay func(client, conn, peer net.Conn) bool
		frame string
		want  int
	}{
		{"spliced", fast(0), whole, leastSendRoom},
		{"not spliced", func(client, conn, peer net.Conn) bool { return fast(0)(client, conn, struct{ net.Conn }{peer}) }, whole, leastSendRoom},
		{"on the general path", general(http.MethodGet, http.NoBody), whole, leastSendRoom},
		{"of an unknown length", general(http.MethodGet, nil), "Transfer-Encoding: chunked\r\n\r\n1000000\r\n", leastSendRoom},
		{"spliced after a request with a body", fast(5), whole, ownSendRoom},
		{"of an unknown length after a request with a body", fast(5), "Transfer-Encoding: chunked\r\n\r\n1000000\r\n", ownSendRoom},
		{"beside an upload", general(http.MethodPost, &uploadBody{}), whole, ownSendRoom},
		{"for a refused tunnel", general(http.MethodConnect, http.NoBody), whole, ownSendRoom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, conn := tcpPair(t)
			upstream, peer := tcpPair(t)
			setOwnSendRoom(t, conn)
			if err := client.(*net.TCPConn).SetReadBuffer(16 << 10); err != nil {
				t.Fatal(err)
			}
			go func() {
				_, _ = io.WriteString(upstream, "HTTP/1.1 403 Forbidden\r\n"+tc.frame)
				_, _ = upstream.Write(make([]byte, 16<<20))
			}()
			done := make(chan bool, 1)
			go func() { done <- tc.relay(client, conn, peer) }()
			part, most, room := make([]byte, 8<<10), 0, 0
			for i := 0; i < 20 || i < 200 && room != tc.want; i++ {
				if _, err := io.ReadFull(client, part); err != nil {
					t.Fatal(err)
				}
				time.Sleep(20 * time.Millisecond)
				var unsent int
				room, unsent = unsentRoom(t, conn)
				most = max(most, unsent)
			}
			if room != tc.want {
				t.Errorf("the socket takes bytes below %d unsent, want %d", room, tc.want)
			}
			// The first part can end just before a whole pipe.
			if limit := quickPart + splicePipeSize + 2*leastSendRoom; tc.want == leastSendRoom && (most == 0 || most > limit) {
				t.Errorf("up to %d bytes wait in the socket, want at most %d", most, limit)
			}
			_ = conn.SetWriteDeadline(time.Now())
			if <-done {
				t.Error("the answer is complete, but the client did not read it")
			}
			if room, _ := unsentRoom(t, conn); room != ownSendRoom {
				t.Errorf("after the answer the limit is %d, want %d", room, ownSendRoom)
			}
		})
	}
}

func TestPipelinedUploadGetsThrough(t *testing.T) {
	client, conn := tcpPair(t)
	if err := client.(*net.TCPConn).SetReadBuffer(16 << 10); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(rawIOTimeout))
	const answer, upload = 512 << 10, 16 << 20
	sent := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		_, err := client.Write(make([]byte, upload))
		sent <- err
	}()
	resp := &http.Response{
		StatusCode: http.StatusOK, ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, ContentLength: answer,
		Body:    io.NopCloser(bytes.NewReader(make([]byte, answer))),
		Request: &http.Request{Method: http.MethodGet, ProtoMajor: 1, ProtoMinor: 1},
	}
	if err := relayResponse(conn, resp, newResponseConn(nil, 0)); err != nil {
		t.Fatalf("the answer waits for a client that sends its next request: %v", err)
	}
	if _, err := io.CopyN(io.Discard, conn, upload); err != nil {
		t.Fatal(err)
	}
	if err := <-sent; err != nil {
		t.Error(err)
	}
}

func slowRoom(t *testing.T, conn net.Conn, r *sendRoom) int {
	t.Helper()
	r.wrote(quickPart, 0)
	r.wrote(splicePipeSize, 2*slowTake)
	room, _ := unsentRoom(t, conn)
	return room
}

func TestClientThatSendsHasNoBound(t *testing.T) {
	for name, urgent := range map[string]bool{"bytes": false, "bytes after an urgent one": true} {
		t.Run(name, func(t *testing.T) {
			client, conn := tcpPair(t)
			own, _ := unsentRoom(t, conn)
			r := newSendRoom(conn, -1, &responseConn{})
			defer r.limit(false)
			if got := slowRoom(t, conn, r); got != leastSendRoom {
				t.Fatalf("the limit is %d, want %d", got, leastSendRoom)
			}
			time.Sleep(lookAgain + lookAgain/2) // the first look finds nothing
			if urgent {
				raw, err := client.(*net.TCPConn).SyscallConn()
				if err != nil {
					t.Fatal(err)
				}
				if cerr := raw.Control(func(fd uintptr) { err = syscall.Sendto(int(fd), []byte("!"), syscall.MSG_OOB, nil) }); cerr != nil || err != nil {
					t.Fatal(cerr, err)
				}
			}
			if _, err := io.WriteString(client, "POST"); err != nil {
				t.Fatal(err)
			}
			lifted := time.Now().Add(4 * lookAgain)
			for room := 0; room != own; room, _ = unsentRoom(t, conn) {
				if time.Now().After(lifted) {
					t.Fatalf("the limit stays at %d", room)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if got := slowRoom(t, conn, newSendRoom(conn, -1, &responseConn{})); got != own {
				t.Errorf("with a request that waits the limit is %d, want %d", got, own)
			}
		})
	}
}

func TestClientWaitsForAnotherAnswer(t *testing.T) {
	for name, limit := range map[string]time.Duration{"for ever": 0, "with a short response timeout": 5 * time.Second} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testClientWaitsForAnotherAnswer(t, limit)
		})
	}
}

func testClientWaitsForAnotherAnswer(t *testing.T, limit time.Duration) {
	const answer = 2 << 20 // Linux 7.0 holds less than 3 MiB on the way, even without a bound
	var one sync.Mutex
	srv := startRawTCPServer(t, func(conn net.Conn) {
		_ = conn.(*net.TCPConn).SetWriteBuffer(32 << 10)
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		one.Lock()
		defer one.Unlock()
		length := answer
		if req.URL.Path == "/second" {
			length = 1
		}
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", length, make([]byte, length))
	})
	cfg := defaultTestConfig(srv.Addr(), &stubTokenProvider{token: "test-token"})
	cfg.ResponseTimeout = limit
	addr, _, _ := startServeForTest(t, cfg, time.Second)
	var clients [2]net.Conn
	for i, path := range []string{"/first", "/second"} {
		clients[i] = dialRawClient(t, addr)
		_ = clients[i].SetDeadline(time.Now().Add(4 * rawIOTimeout))
		if err := clients[i].(*net.TCPConn).SetReadBuffer(64 << 10); err != nil {
			t.Fatal(err)
		}
		writeProxyGet(t, clients[i], "example.test", path)
		time.Sleep(200 * time.Millisecond)
	}
	for i, want := range []int64{1, answer} {
		resp, err := http.ReadResponse(bufio.NewReader(clients[1-i]), nil)
		if err != nil {
			t.Fatalf("answer %d: %v", 2-i, err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if n != want || err != nil {
			t.Errorf("answer %d has %d bytes, %v", 2-i, n, err)
		}
	}
}

func TestClientThatTakesNothingHasNoBound(t *testing.T) {
	client, conn := tcpPair(t)
	own, _ := unsentRoom(t, conn)
	r := newSendRoom(conn, -1, &responseConn{})
	defer r.limit(false)
	take := func() {
		t.Helper()
		if _, err := conn.Write([]byte("a")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	pause := func(d time.Duration) int {
		r.mu.Lock()
		r.tookAt = r.tookAt.Add(-d)
		r.mu.Unlock()
		r.lookAtClient()
		room, _ := unsentRoom(t, conn)
		return room
	}
	take()
	if got := slowRoom(t, conn, r); got != leastSendRoom {
		t.Fatalf("the limit is %d, want %d", got, leastSendRoom)
	}
	if got := pause(longestPause / 2); got != leastSendRoom {
		t.Errorf("after a short pause the limit is %d, want %d", got, leastSendRoom)
	}
	take()
	if got := pause(longestPause / 2); got != leastSendRoom {
		t.Errorf("after a second short pause the limit is %d, want %d", got, leastSendRoom)
	}
	if got := pause(longestPause); got != own {
		t.Errorf("after a long pause the limit is %d, want %d", got, own)
	}
	if got := slowRoom(t, conn, r); got != own {
		t.Errorf("the limit is back at %d for a client that still takes nothing", got)
	}
	take()
	if got := slowRoom(t, conn, r); got != leastSendRoom {
		t.Errorf("for a client that takes bytes again the limit is %d, want %d", got, leastSendRoom)
	}
}

func TestClientThatOnlyEndsItsSideStaysBounded(t *testing.T) {
	client, conn := tcpPair(t)
	r := newSendRoom(conn, -1, &responseConn{})
	defer r.limit(false)
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if got := slowRoom(t, conn, r); got != leastSendRoom {
		t.Errorf("the limit is %d, want %d", got, leastSendRoom)
	}
}

func startStalledClients(t *testing.T, direct bool, maxConns int, drain time.Duration, n int) (clients []net.Conn, addr, target string, size int64, shutdown func(), served <-chan struct{}) {
	t.Helper()
	size = 2 << 20
	srv := startRawTCPServer(t, func(conn net.Conn) {
		_ = conn.(*net.TCPConn).SetWriteBuffer(32 << 10)
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", size, make([]byte, size))
		}
	})
	cfg := defaultTestConfig(srv.Addr(), &stubTokenProvider{token: "test-token"})
	cfg.MaxConns = maxConns
	if target = "example.test"; direct {
		target, cfg.NoProxy = srv.Addr(), NewNoProxyMatcher("127.0.0.1")
	}
	addr, shutdown, served = startServeForTest(t, cfg, drain)
	for range n {
		c := dialRawClient(t, addr)
		_ = c.SetDeadline(time.Now().Add(4 * rawIOTimeout))
		if err := c.(*net.TCPConn).SetReadBuffer(64 << 10); err != nil {
			t.Fatal(err)
		}
		writeProxyGet(t, c, target, "/")
		clients = append(clients, c)
	}
	return clients, addr, target, size, shutdown, served
}

func TestStalledClientsGiveTheirPlacesBack(t *testing.T) {
	for name, direct := range map[string]bool{"through the upstream": false, "direct": true} {
		t.Run(name, func(t *testing.T) {
			clients, addr, target, _, _, _ := startStalledClients(t, direct, 2, time.Second, 2)
			for _, c := range clients {
				if err := closeWrite(c); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(200 * time.Millisecond)
			next := dialRawClient(t, addr)
			_ = next.SetDeadline(time.Now().Add(2 * rawIOTimeout))
			writeProxyGet(t, next, target, "/")
			resp, err := http.ReadResponse(bufio.NewReader(next), nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("status %d beside two clients that read nothing", resp.StatusCode)
			}
		})
	}
}

func TestStalledClientGetsItsAnswerFromAStoppingProxy(t *testing.T) {
	for _, drain := range []time.Duration{0, 2 * time.Second} {
		t.Run(drain.String(), func(t *testing.T) {
			clients, _, _, size, shutdown, served := startStalledClients(t, false, 0, drain, 1)
			time.Sleep(time.Second)
			shutdown()
			waitServe(t, served, drain+rawIOTimeout)
			resp, err := http.ReadResponse(bufio.NewReader(clients[0]), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close() //nolint:errcheck // test cleanup
			if n, err := io.Copy(io.Discard, resp.Body); n != size || err != nil {
				t.Errorf("%d of %d bytes, %v", n, size, err)
			}
		})
	}
}

func TestPlentyIsAQuarterOfThePlaces(t *testing.T) {
	for _, tc := range []struct {
		limit, taken int
		want         bool
	}{{0, 0, true}, {1, 0, true}, {1, 1, false}, {8, 6, true}, {8, 7, false}} {
		slots := newSessionSlots(tc.limit)
		for range tc.taken {
			slots.acquire(t.Context())
		}
		if got := slots.plenty(); got != tc.want {
			t.Errorf("%d of %d places taken: plenty is %t, want %t", tc.taken, tc.limit, got, tc.want)
		}
	}
}

func TestLongestPauseEndsBeforeTheOtherAnswer(t *testing.T) {
	_, conn := tcpPair(t)
	for limit, want := range map[time.Duration]time.Duration{0: 8 * time.Second, 5 * time.Minute: 8 * time.Second, 6 * time.Second: 2 * time.Second} {
		if got := newSendRoom(conn, -1, &responseConn{timeout: limit}).pause; got != want {
			t.Errorf("with a response timeout of %v the longest pause is %v, want %v", limit, got, want)
		}
	}
}

func TestShortResponseTimeoutLiftsTheBoundEarly(t *testing.T) {
	_, conn := tcpPair(t)
	r := newSendRoom(conn, -1, &responseConn{timeout: 90 * time.Millisecond})
	defer r.limit(false)
	slowRoom(t, conn, r)
	start := time.Now()
	for r.bounded() {
		if time.Since(start) >= lookAgain {
			t.Fatalf("the bound is still there after %v", lookAgain)
		}
		time.Sleep(time.Millisecond)
	}
}
