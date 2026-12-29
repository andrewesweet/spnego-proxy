package proxy

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// setupScript is what the upstream proxy does with its n-th connection, after
// the request of a CONNECT has arrived.
type setupScript struct {
	name    string
	answer  func(n int, conn net.Conn)
	refused bool // there is no upstream proxy
	early   string
	token   string
	limits  func(cfg *Config)
}

func say(parts ...string) func(int, net.Conn) {
	return func(_ int, conn net.Conn) {
		for i, part := range parts {
			if i > 0 {
				time.Sleep(20 * time.Millisecond)
			}
			_, _ = io.WriteString(conn, part)
		}
	}
}

var setupScripts = []setupScript{
	{name: "agreement", answer: say("HTTP/1.1 200 OK\r\n\r\n")},
	{name: "agreement and early data", answer: say("HTTP/1.1 200 OK\r\n\r\nhello "), early: "early"},
	{name: "agreement in two parts", answer: say("HTTP/1.1 200 ", "OK\r\n\r\nrest")},
	{name: "agreement with fields", answer: say("HTTP/1.1 200 OK\r\nX-Field: a\r\nConnection: x\r\n\r\n")},
	{name: "agreement after an interim answer", answer: say("HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n")},
	{name: "refusal", answer: say("HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied")},
	{name: "refusal of the token", answer: func(n int, conn net.Conn) {
		say(map[bool]string{true: upstream407WireResponse, false: "HTTP/1.1 200 OK\r\n\r\n"}[n == 0])(n, conn)
	}},
	{name: "refusal of every token", answer: say(upstream407WireResponse)},
	{name: "no answer but the end", answer: func(_ int, conn net.Conn) { _ = conn.Close() }},
	{name: "part of an answer and the end", answer: func(n int, conn net.Conn) {
		say("HTTP/1.1 200 OK\r\n")(n, conn)
		_ = conn.Close()
	}},
	{name: "reset", answer: func(_ int, conn net.Conn) { resetConn(conn) }},
	{name: "not HTTP", answer: say("SSH-2.0-server\r\n\r\n")},
	{name: "a long token", answer: say("HTTP/1.1 200 OK\r\n\r\n"), token: strings.Repeat("t", 12<<20)},
	{name: "nobody listens", refused: true},
	{name: "silence past the limit for an answer", answer: say(), limits: func(cfg *Config) { cfg.ResponseTimeout = 80 * time.Millisecond }},
	{name: "silence past the limit for the set-up", answer: say(), limits: func(cfg *Config) { cfg.TunnelSetupTimeout = 80 * time.Millisecond }},
	{name: "agreement past the limit", limits: func(cfg *Config) { cfg.TunnelSetupTimeout = 80 * time.Millisecond }, answer: func(n int, conn net.Conn) {
		time.Sleep(120 * time.Millisecond)
		say("HTTP/1.1 200 OK\r\n\r\n")(n, conn)
	}},
	// Each wait has the whole limit. The first one is over once a byte is there.
	{name: "refusal with a late end", limits: func(cfg *Config) { cfg.ResponseTimeout = 300 * time.Millisecond }, answer: func(n int, conn net.Conn) {
		time.Sleep(200 * time.Millisecond)
		say("HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nden")(n, conn)
		time.Sleep(200 * time.Millisecond)
		say("ied")(n, conn)
	}},
}

var (
	testAddress = regexp.MustCompile(`127\.\d+\.\d+\.\d+:\d+`)
	testTime    = regexp.MustCompile(`time=\S+ |level=INFO msg="(shutting down|all connections).*\n|Date: .* GMT`)
)

// TestLoopSetupMatchesGeneralPath sets up tunnels in an event loop and in a
// goroutine. The client sees the same bytes, the log has the same lines and the
// server gets the same requests.
func TestLoopSetupMatchesGeneralPath(t *testing.T) {
	var logged lockedBuffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(before)
	for _, script := range setupScripts {
		t.Run(script.name, func(t *testing.T) {
			var seen [2]string
			for i, field := range []string{"", "Connection: x-general\r\n"} { // the second is not for a loop
				logged.reset()
				got := runSetupScript(t, script, field)
				got += "log: " + logged.String()
				seen[i] = testAddress.ReplaceAllString(testTime.ReplaceAllString(got, ""), "ADDRESS")
			}
			if seen[0] != seen[1] {
				t.Errorf("the loop gave\n%.2000s\nand the general path\n%.2000s", seen[0], seen[1])
			}
		})
	}
}

func runSetupScript(t *testing.T, script setupScript, field string) string {
	t.Helper()
	var requests [4]lockedBuffer // what each connection brought, with the lines of the request in order
	var connections atomic.Int32
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		n := int(connections.Add(1)) - 1
		r := bufio.NewReader(conn)
		var head []string
		for line := ""; line != "\r\n"; head = append(head, line[:min(len(line), 80)]) {
			var err error
			if line, err = r.ReadString('\n'); err != nil {
				return
			}
		}
		slices.Sort(head)
		_, _ = requests[n].Write([]byte(strings.Join(head, "")))
		script.answer(n, conn)
		echo, _ := io.ReadAll(r)
		_, _ = requests[n].Write(append(append([]byte("then "), echo...), '\n'))
	})
	addr := upstream.Addr()
	if script.refused {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = l.Addr().String()
		_ = l.Close()
	}
	token := script.token
	if token == "" {
		token = "tok"
	}
	cfg := defaultTestConfig(addr, &stubTokenProvider{token: token})
	if script.limits != nil {
		script.limits(&cfg)
	}
	proxy, shutdown, served := startServeForTest(t, cfg, rawIOTimeout)
	client := dialRawClient(t, proxy)
	if _, err := io.WriteString(client, "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n"+field+"\r\n"+script.early); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(client)
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect}) //nolint:bodyclose // the test reads what follows
	if err != nil {
		t.Fatal(err)
	}
	got := resp.Status + " "
	for _, name := range []string{"Via", "Proxy-Status", "Content-Type", "Content-Length", "Connection", "X-Field", "Date"} {
		if value := resp.Header.Get(name); value != "" && name != "Date" {
			got += name + ": " + value + "\n"
		} else if name == "Date" && value == "" {
			got += "no date\n"
		}
	}
	if resp.StatusCode == http.StatusOK {
		_, _ = io.WriteString(client, " and more")
	}
	_ = closeWrite(client)
	// The server sees the end only after its answer. So let it finish first.
	rest, err := io.ReadAll(r)
	got += string(rest)
	if err != nil {
		got += err.Error()
	}
	_ = client.Close()
	shutdown() // waits for the log line
	waitServe(t, served, rawIOTimeout)
	_ = upstream.ln.Close()
	upstream.wg.Wait()
	got += "\nserver: "
	for i := range requests {
		got += requests[i].String()
	}
	return got
}

// openSetups starts n set-ups that wait for the upstream proxy's answer. The
// answer follows, or the connection closes, when release does.
func openSetups(t *testing.T, cfg Config, n int, reached <-chan struct{}) (clients []net.Conn, shutdown func(), served <-chan struct{}) {
	t.Helper()
	addr, shutdown, served := startServeForTest(t, cfg, 100*time.Millisecond)
	t.Cleanup(func() { shutdown(); waitServe(t, served, rawIOTimeout) }) // no late log lines
	for range n {
		client := dialRawClient(t, addr)
		if _, err := io.WriteString(client, "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		clients = append(clients, client)
	}
	for range n {
		select {
		case <-reached:
		case <-time.After(rawIOTimeout):
			t.Fatal("a request did not reach the upstream proxy")
		}
	}
	return clients, shutdown, served
}

// silentProxy reads requests and never answers. It reports each request and each
// end of a connection.
func silentProxy(t *testing.T) (addr string, reached, ended chan struct{}) {
	t.Helper()
	reached, ended = make(chan struct{}, 100), make(chan struct{}, 100)
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		reached <- struct{}{}
		_, _ = io.Copy(io.Discard, conn)
		ended <- struct{}{}
	})
	return upstream.Addr(), reached, ended
}

// TestLoopSetupHasNoGoroutine holds the reason for the set-up in the loop.
func TestLoopSetupHasNoGoroutine(t *testing.T) {
	const setups = 60
	addr, reached, ended := silentProxy(t)
	before := runtime.NumGoroutine()
	clients, _, _ := openSetups(t, defaultTestConfig(addr, &stubTokenProvider{token: "tok"}), setups, reached)
	// The server of the test has one for each connection.
	if extra := runtime.NumGoroutine() - before - setups; extra > setups/2 {
		t.Errorf("%d set-ups have %d goroutines", setups, extra)
	}
	// A client that goes away ends its set-up at once.
	resetConn(clients[0])
	select {
	case <-ended:
	case <-time.After(rawIOTimeout):
		t.Error("the upstream connection stays open after the client has gone")
	}
	// The end of the sending is not the end of the client.
	_ = closeWrite(clients[1])
	select {
	case <-ended:
		t.Error("the upstream connection closed although the client still waits")
	case <-time.After(50 * time.Millisecond):
	}
}

// TestLoopSetupEndsAtShutdown demands that Serve does not wait for a set-up
// longer than the time for a shutdown, and that nothing stays open.
func TestLoopSetupEndsAtShutdown(t *testing.T) {
	addr, reached, ended := silentProxy(t)
	clients, shutdown, served := openSetups(t, defaultTestConfig(addr, &stubTokenProvider{token: "tok"}), 3, reached)
	shutdown()
	waitServe(t, served, rawIOTimeout)
	for _, client := range clients {
		if n, err := client.Read(make([]byte, 1)); n != 0 || isTimeoutError(err) {
			t.Errorf("the client got %d bytes, %v", n, err)
		}
		select {
		case <-ended:
		case <-time.After(rawIOTimeout):
			t.Fatal("an upstream connection stays open")
		}
	}
}

// TestLoopSetupDialEnds has an upstream proxy that never completes a connection.
func TestLoopSetupDialEnds(t *testing.T) {
	addr := fullListener(t)
	cfg := defaultTestConfig(addr, &stubTokenProvider{token: "tok"})
	const limit = 200 * time.Millisecond
	cfg.UpstreamTLS.Dialer = NewTCPDialer(limit)
	proxy, _, _ := startServeForTest(t, cfg, time.Second)
	for _, field := range []string{"", "Connection: x-general\r\n"} {
		client := dialRawClient(t, proxy)
		start := time.Now()
		_, _ = io.WriteString(client, "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n"+field+"\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		status := resp.Header.Get(headerProxyStatus)
		if took := time.Since(start); resp.StatusCode != http.StatusGatewayTimeout || !strings.Contains(status, "connection_timeout") || took < limit || took > 10*limit {
			t.Errorf("with %q: %s, %s after %v", field, resp.Status, status, took)
		}
	}
}

// TestLoopSetupSharesClock gives two set-ups in one loop different limits. The
// later limit must not hide the earlier one.
func TestLoopSetupSharesClock(t *testing.T) {
	addr, reached, _ := silentProxy(t)
	long := defaultTestConfig(addr, &stubTokenProvider{token: "tok"})
	long.TunnelSetupTimeout, long.ResponseTimeout = time.Minute, time.Minute
	openSetups(t, long, runtime.GOMAXPROCS(0), reached)
	short := long
	short.TunnelSetupTimeout = 50 * time.Millisecond
	clients, _, _ := openSetups(t, short, runtime.GOMAXPROCS(0), reached)
	for _, client := range clients {
		_ = client.SetReadDeadline(time.Now().Add(rawIOTimeout / 2))
		if _, err := client.Read(make([]byte, 1)); err != nil {
			t.Errorf("no answer at the limit: %v", err)
		}
	}
}
