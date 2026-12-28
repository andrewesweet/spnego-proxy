package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	plainRequest = "GET http://a.example/first HTTP/1.1\r\nHost: a.example\r\n\r\n"
	plainAnswer  = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nplain"
	relayPause   = 15 * time.Millisecond
)

// inLoop reports whether an event loop serves the client with the given address.
func inLoop(client net.Addr) bool {
	for _, l := range tunnelLoops.all {
		l.mu.Lock()
		found := slices.ContainsFunc(l.slots, func(t *tunnel) bool {
			return t != nil && t.loop.relay != nil && t.loop.relay.s.clientAddr == client.String()
		})
		l.mu.Unlock()
		if found {
			return true
		}
	}
	return false
}

func waitInLoop(t *testing.T, client net.Addr) {
	t.Helper()
	for deadline := time.Now().Add(rawIOTimeout); !inLoop(client); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no event loop has the client")
		}
	}
}

// relayScript is what both sides send once an event loop has the client. An empty
// part of a side is a pause.
type relayScript struct {
	name     string
	requests []string
	// answers has the parts of the answer to the n-th request, which are sent after
	// so many octets of the request as early says, or all of them if that is 0.
	answers [][]string
	early   int
	end     string // what the server does after its last answer: "close", "reset" or nothing
	limits  func(cfg *Config)
	stays   bool // the loop has to serve all of it by itself
}

func get(fields ...string) string {
	return "GET http://a.example/x HTTP/1.1\r\nHost: a.example\r\n" + strings.Join(fields, "") + "\r\n"
}

func post(length int, body string, fields ...string) string {
	return fmt.Sprintf("POST http://a.example/x HTTP/1.1\r\nHost: a.example\r\nContent-Length: %d\r\n%s\r\n%s", length, strings.Join(fields, ""), body)
}

func answer(status, fields, body string) string {
	return "HTTP/1.1 " + status + "\r\n" + fields + fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body)
}

var relayScripts = []relayScript{
	{name: "plain requests", stays: true, requests: []string{get(), get("X-A: b\r\n"), get()}, answers: [][]string{{plainAnswer}}},
	{name: "a body with its head", stays: true, requests: []string{post(4, "body"), get()}, answers: [][]string{{plainAnswer}}},
	{name: "an empty body", stays: true, requests: []string{post(0, ""), get()}, answers: [][]string{{plainAnswer}}},
	{name: "an answer in parts", stays: true, requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", "", "one", "", "two", "", "xyz"}, {plainAnswer}}},
	{name: "an answer with fields", stays: true, requests: []string{get()}, answers: [][]string{{answer("404 Not Found", "Keep-Alive: x\r\nDate: today\r\nVia: 1.1 other\r\nProxy-Authenticate: Basic\r\n", "gone")}}},
	{name: "a body after its head", requests: []string{post(4, ""), "", "bo", "", "dy", get()}, answers: [][]string{{plainAnswer}}},
	{name: "a long answer", requests: []string{get(), get()}, answers: [][]string{{answer("200 OK", "", strings.Repeat("long ", 60_000))}, {plainAnswer}}},
	{name: "an answer larger than one read", requests: []string{get(), get()}, answers: [][]string{{answer("200 OK", "", strings.Repeat("x", 40_000))}, {plainAnswer}}},
	{name: "pipelined requests", requests: []string{get("X-N: 1\r\n") + get("X-N: 2\r\n") + post(3, "abc") + get("X-N: 4\r\n")}, answers: [][]string{{plainAnswer}}},
	{name: "a request before the answer to the last", requests: []string{get("X-N: 1\r\n"), "", get("X-N: 2\r\n")}, answers: [][]string{{"", "", "", plainAnswer}, {plainAnswer}}},
	{name: "interim answers", requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 103 Early Hints\r\nLink: a\r\n\r\n", "", "HTTP/1.1 102 Processing\r\n\r\n" + plainAnswer}, {plainAnswer}}},
	{name: "Expect", requests: []string{post(4, "", "Expect: 100-continue\r\n"), "", "", "body"}, early: 1, answers: [][]string{{"HTTP/1.1 100 Continue\r\n\r\n", "", "", "", plainAnswer}}},
	{name: "HEAD", requests: []string{"HEAD http://a.example/x HTTP/1.1\r\nHost: a.example\r\n\r\n", get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n"}, {plainAnswer}}},
	{name: "204", requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 204 No Content\r\n\r\n"}, {plainAnswer}}},
	{name: "304", requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 304 Not Modified\r\nContent-Length: 500\r\n\r\n"}, {plainAnswer}}},
	{name: "an answer that ends with its connection", end: "close", requests: []string{get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\n\r\nsome", "", " bytes"}}},
	{name: "the same after a reset", end: "reset", requests: []string{get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\n\r\nsome", "", ""}}},
	{name: "a chunked answer", requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", "", "0\r\n\r\n"}, {plainAnswer}}},
	{name: "a chunked request", requests: []string{"POST http://a.example/x HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", "", "0\r\n\r\n", get()}, answers: [][]string{{plainAnswer}}},
	{name: "407", requests: []string{get(), get()}, answers: [][]string{{upstream407WireResponse}, {plainAnswer}}},
	{name: "407 every time", requests: []string{get(), get(), get()}, answers: [][]string{{upstream407WireResponse}}},
	{name: "an answer before the end of the request", requests: []string{post(8, "half"), "", "", "", "rest", get()}, early: 4, answers: [][]string{{plainAnswer}}},
	{name: "a refusal before the end of the request", end: "close", requests: []string{post(8, "half"), "", "", ""}, early: 4, answers: [][]string{{answer("413 Too Large", "Connection: close\r\n", "no")}}},
	{name: "bytes that nobody asked for", requests: []string{get(), "", "", get()}, answers: [][]string{{plainAnswer + "HTTP/1.1 200 OK\r\n"}, {plainAnswer}}},
	{name: "the same later", requests: []string{get(), "", "", "", get()}, answers: [][]string{{plainAnswer, "", "HTTP/1.1 200 OK\r\n"}, {plainAnswer}}},
	{name: "the server closes an idle connection", end: "close", requests: []string{get(), "", "", get()}, answers: [][]string{{plainAnswer}}},
	{name: "the server resets an idle connection", end: "reset", requests: []string{get(), "", "", get()}, answers: [][]string{{plainAnswer}}},
	{name: "no answer but the end", end: "close", requests: []string{get()}, answers: [][]string{{""}}},
	{name: "no answer but a reset", end: "reset", requests: []string{get()}, answers: [][]string{{""}}},
	{name: "half an answer and the end", end: "close", requests: []string{get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nfour"}}},
	{name: "half an answer, a pause and a reset", end: "reset", requests: []string{get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nfour", "", ""}}},
	{name: "half a head and the end", end: "close", requests: []string{get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-"}}},
	{name: "a head with bare LF", requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 200 OK\nContent-Length: 2\n\nab"}, {plainAnswer}}},
	{name: "not HTTP", requests: []string{get()}, answers: [][]string{{"SSH-2.0-server\r\n\r\n"}}},
	{name: "the server wants to close", end: "close", requests: []string{get(), "", get()}, answers: [][]string{{answer("200 OK", "Connection: close\r\n", "last")}}},
	{name: "the client wants to close", requests: []string{get("Connection: close\r\n"), "", get()}, answers: [][]string{{plainAnswer}}},
	{name: "HTTP/1.0", requests: []string{"GET http://a.example/x HTTP/1.0\r\nHost: a.example\r\n\r\n"}, answers: [][]string{{plainAnswer}}},
	{name: "a request for the proxy to refuse", requests: []string{"GET /x HTTP/1.1\r\nHost: a.example\r\n\r\n"}, answers: [][]string{{plainAnswer}}},
	{name: "a loop of proxies", requests: []string{get("Via: 1.1 " + testPseudonym + "\r\n"), get()}, answers: [][]string{{plainAnswer}}},
	{name: "two lengths", requests: []string{"POST http://a.example/x HTTP/1.1\r\nHost: a.example\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab"}, answers: [][]string{{plainAnswer}}},
	{name: "a long head", requests: []string{get("X-Long: " + strings.Repeat("y", 9000) + "\r\n"), get()}, answers: [][]string{{plainAnswer}}},
	{name: "empty line before the request", requests: []string{"\r\n" + get(), get()}, answers: [][]string{{plainAnswer}}},
	{name: "CONNECT", early: 1, requests: []string{"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n", "", "through"}, answers: [][]string{{"HTTP/1.1 200 OK\r\n\r\n"}}},
	{name: "half a request", requests: []string{"GET http://a.exam"}, limits: func(cfg *Config) { cfg.ReadTimeout = 60 * time.Millisecond }, answers: [][]string{{plainAnswer}}},
	{name: "no answer in time", requests: []string{get(), get()}, limits: func(cfg *Config) { cfg.ResponseTimeout = 60 * time.Millisecond }, answers: [][]string{{"", "", "", "", "", "", ""}}},
	{name: "the rest of an answer not in time", requests: []string{get()}, limits: func(cfg *Config) { cfg.ResponseTimeout = 60 * time.Millisecond }, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nfour", "", "", "", "", "", ""}}},
}

// TestLoopRelayMatchesGeneralPath sends the same requests and answers through an
// event loop and through a goroutine. The client sees the same bytes, the server
// gets the same ones, the log has the same lines, and the provider is asked and
// told the same.
func TestLoopRelayMatchesGeneralPath(t *testing.T) {
	var logged lockedBuffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(before)
	scripts := slices.Clone(relayScripts)
	for at := 1; at < len(get()); at++ {
		scripts = append(scripts, relayScript{
			name: fmt.Sprintf("a request cut after %d octets", at), requests: []string{get()[:at], "", get()[at:], get()}, answers: [][]string{{plainAnswer}},
		})
	}
	for at := 1; at < len(plainAnswer); at++ {
		scripts = append(scripts, relayScript{
			name: fmt.Sprintf("an answer cut after %d octets", at), requests: []string{get(), get()}, answers: [][]string{{plainAnswer[:at], "", plainAnswer[at:]}, {plainAnswer}},
		})
	}
	t.Run("all", func(t *testing.T) {
		for _, script := range append(scripts, randomRelayScripts(60)...) {
			t.Run(script.name, func(t *testing.T) {
				t.Parallel()
				compareRelays(t, script, &logged)
			})
		}
	})
	// Each run has looked only at the lines with its client.
	for line := range strings.Lines(testTime.ReplaceAllString(logged.String(), "")) {
		if !strings.Contains(line, "127.1.") {
			t.Errorf("a line without its client: %s", line)
		}
	}
}

func compareRelays(t *testing.T, script relayScript, logged *lockedBuffer) {
	t.Helper()
	var seen [2]string
	for i, loop := range []bool{true, false} {
		got := runRelayScript(t, script, loop, logged)
		// The general path sorts the fields if the answer beats the end of the upload.
		got += fmt.Sprintf("with Date: %d", len(testDate.FindAllString(got, -1)))
		got = testDate.ReplaceAllString(got, "")
		seen[i] = testAddress.ReplaceAllString(testTime.ReplaceAllString(got, ""), "ADDRESS")
	}
	if seen[0] != seen[1] {
		same := 0
		for same < min(len(seen[0]), len(seen[1])) && seen[0][same] == seen[1][same] {
			same++
		}
		from := max(same-300, 0)
		t.Errorf("%.900q\nafter %d octets the loop gave\n%.1500q\nand the general path\n%.1500q", script.requests, same, seen[0][from:], seen[1][from:])
	}
}

// randomRelayScripts makes n scripts from the parts of the others.
func randomRelayScripts(n int) (scripts []relayScript) {
	r := rand.New(rand.NewPCG(4, 4)) //nolint:gosec // the same ones each time
	for i := range n {
		// An answer to HEAD may meet a GET, which then waits for the body.
		s := relayScript{name: fmt.Sprintf("random %d", i), limits: func(cfg *Config) { cfg.ResponseTimeout = 300 * time.Millisecond }}
		for range 1 + r.IntN(6) {
			from := relayScripts[r.IntN(len(relayScripts))]
			if from.limits != nil || from.end != "" || from.early != 0 || strings.HasPrefix(from.requests[0], "CONNECT") {
				continue
			}
			s.requests = append(append(s.requests, from.requests...), "")
			for range strings.Count(strings.Join(from.requests, ""), " HTTP/1.1\r\n") {
				s.answers = append(s.answers, from.answers[r.IntN(len(from.answers))])
			}
		}
		if len(s.answers) > 0 {
			scripts = append(scripts, s)
		}
	}
	return scripts
}

// relayServer is an upstream proxy that follows a script.
type relayServer struct {
	script   relayScript
	mu       sync.Mutex
	got      strings.Builder
	answered int
}

func (s *relayServer) serve(conn net.Conn) {
	r := bufio.NewReader(conn)
	for {
		var head []string
		for line := ""; line != "\r\n"; head = append(head, line[:min(len(line), 80)]) {
			var err error
			if line, err = r.ReadString('\n'); err != nil {
				return
			}
		}
		first := head[0]
		slices.Sort(head) // the paths order the fields in their own ways
		s.mu.Lock()
		s.got.WriteString(first + strings.Join(head, ""))
		n := s.answered
		if !strings.Contains(first, "/first") {
			s.answered++
		}
		s.mu.Unlock()
		if strings.Contains(first, "/first") {
			_, _ = io.WriteString(conn, plainAnswer)
			continue
		}
		body := s.body(r, first, head)
		if s.script.early == 0 {
			s.take(body)
		}
		for _, part := range s.script.answers[min(n, len(s.script.answers)-1)] {
			if part == "" {
				time.Sleep(relayPause)
			}
			_, _ = io.WriteString(conn, part)
		}
		if last := n >= len(s.script.answers)-1; last && s.script.end == "close" {
			_ = conn.Close()
			return
		} else if last && s.script.end == "reset" {
			resetConn(conn)
			return
		}
		if s.script.early != 0 {
			s.take(body)
		}
	}
}

// body returns the body of the request with the given head.
func (s *relayServer) body(r *bufio.Reader, first string, head []string) io.Reader {
	length := 0
	for _, line := range head {
		_, _ = fmt.Sscanf(line, "Content-Length: %d", &length)
		if strings.HasPrefix(line, "Transfer-Encoding") {
			req := &http.Request{Method: http.MethodPost}
			resp, err := http.ReadResponse(bufio.NewReader(io.MultiReader(strings.NewReader("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"), r)), req) //nolint:bodyclose // it is a request
			if err != nil {
				return strings.NewReader("")
			}
			return resp.Body
		}
	}
	if strings.HasPrefix(first, http.MethodConnect) {
		return io.LimitReader(r, int64(len("through")))
	}
	return io.LimitReader(r, int64(length))
}

func (s *relayServer) take(body io.Reader) {
	p, _ := io.ReadAll(body)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got.Write(append(p, '\n'))
}

var relayClients atomic.Int32

// testDate matches the field that the proxy adds to an answer without one.
var testDate = regexp.MustCompile(`Date: [^\r\n]*\r\n`)

func runRelayScript(t *testing.T, script relayScript, loop bool, logged *lockedBuffer) string {
	t.Helper()
	server := &relayServer{script: script}
	upstream := startRawTCPServer(t, server.serve)
	provider := newWatchedBreaker()
	cfg := defaultTestConfig(upstream.Addr(), provider)
	if script.limits != nil {
		script.limits(&cfg)
	}
	if cfg.loopAfter = 1; !loop {
		cfg.loopAfter = math.MaxInt
	}
	proxy, shutdown, served := startServeForTest(t, cfg, rawIOTimeout)
	// Connections to different places may share a port, so each run has its own address.
	n := relayClients.Add(1)
	host := fmt.Sprintf("127.1.%d.%d", n>>8, n&0xff)
	client, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(host)}, Timeout: rawIOTimeout}).DialContext(t.Context(), "tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	_ = client.SetDeadline(time.Now().Add(rawIOTimeout))
	r := bufio.NewReader(client)
	for range 2 { // the first one opens the connection, the second goes the short way
		if _, err := io.WriteString(client, plainRequest); err != nil {
			t.Fatal(err)
		}
		for line := ""; line != "\r\n"; {
			var err error
			if line, err = r.ReadString('\n'); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := io.ReadFull(r, make([]byte, len("plain"))); err != nil {
			t.Fatal(err)
		}
	}
	if loop {
		waitInLoop(t, client.LocalAddr())
	}
	// Read all the time, because an answer may be longer than the buffers.
	var got lockedBuffer
	var last atomic.Int64
	ended := make(chan string)
	go func() {
		p := make([]byte, 64<<10)
		for {
			n, err := r.Read(p)
			_, _ = got.Write(p[:n])
			last.Add(int64(n))
			if err != nil {
				ended <- err.Error()
				return
			}
		}
	}()
	for _, part := range script.requests {
		if part == "" {
			time.Sleep(relayPause)
			continue
		}
		_, _ = io.WriteString(client, part)
		if strings.HasSuffix(part, "\r\n\r\n") || strings.HasPrefix(part, "POST") {
			awaitQuiet(&last)
		}
	}
	awaitQuiet(&last)
	if script.stays && loop && !inLoop(client.LocalAddr()) {
		t.Error("the loop gave the client back")
	}
	_ = closeWrite(client)
	end := <-ended
	shutdown() // waits for the log lines
	waitServe(t, served, rawIOTimeout)
	lines := "log: "
	for line := range strings.Lines(logged.String()) {
		if strings.Contains(line, host+":") {
			lines += line
		}
	}
	_ = client.Close()
	_ = upstream.ln.Close()
	upstream.wg.Wait()
	return got.String() + end + "\nserver: " + server.got.String() + provider.String() + lines
}

// awaitQuiet waits until the client gets no more bytes for three pauses.
func awaitQuiet(got *atomic.Int64) {
	for quiet, before := 0, got.Load(); quiet < 3; {
		time.Sleep(relayPause)
		if now := got.Load(); now == before {
			quiet++
		} else {
			quiet, before = 0, now
		}
	}
}

// watchedBreaker records what the proxy asks and tells the breaker.
type watchedBreaker struct {
	*CircuitBreakerTokenProvider
	asked, refused atomic.Int32
}

func newWatchedBreaker() *watchedBreaker {
	return &watchedBreaker{CircuitBreakerTokenProvider: NewCircuitBreakerTokenProvider(&stubTokenProvider{token: "tok"}, 3, time.Minute)}
}

func (p *watchedBreaker) grant(ctx context.Context, old *tokenGrant) (tokenGrant, error) {
	p.asked.Add(1)
	return p.CircuitBreakerTokenProvider.grant(ctx, old)
}

func (p *watchedBreaker) rejected(old tokenGrant) {
	p.refused.Add(1)
	p.CircuitBreakerTokenProvider.rejected(old)
}

func (p *watchedBreaker) String() string {
	return fmt.Sprintf("breaker: asked %d, refused %d, %v, %+v\n", p.asked.Load(), p.refused.Load(), p.cb.State(), p.cb.Counts())
}

// joinedClient returns a client that an event loop serves, or a goroutine if loop
// is false. The upstream proxy answers the first two requests and gives the
// connection to serve then.
func joinedClient(t *testing.T, loop bool, serve func(net.Conn, *bufio.Reader), limits func(*Config), drain time.Duration) (client net.Conn, r *bufio.Reader, shutdown func(), served <-chan struct{}) {
	t.Helper()
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		r := bufio.NewReader(conn)
		for range 2 {
			if _, err := http.ReadRequest(r); err != nil {
				return
			}
			_, _ = io.WriteString(conn, plainAnswer)
		}
		serve(conn, r)
	})
	cfg := defaultTestConfig(upstream.Addr(), &stubTokenProvider{token: "tok"})
	if limits != nil {
		limits(&cfg)
	}
	if cfg.loopAfter = 1; !loop {
		cfg.loopAfter = math.MaxInt
	}
	addr, shutdown, served := startServeForTest(t, cfg, drain)
	client = dialRawClient(t, addr)
	r = bufio.NewReader(client)
	for range 2 {
		_, _ = io.WriteString(client, plainRequest)
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	if loop {
		waitInLoop(t, client.LocalAddr())
	}
	return client, r, shutdown, served
}

// TestLoopRelayClocks checks each limit of a client with requests, in an event
// loop and in a goroutine: what the client gets, and when.
func TestLoopRelayClocks(t *testing.T) {
	const limit = 150 * time.Millisecond
	never := func(conn net.Conn, _ *bufio.Reader) { _, _ = io.Copy(io.Discard, conn) }
	half := func(conn net.Conn, r *bufio.Reader) {
		_, _ = http.ReadRequest(r)
		time.Sleep(limit / 2)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nfour")
		_, _ = io.Copy(io.Discard, conn)
	}
	late := func(conn net.Conn, r *bufio.Reader) {
		_, _ = http.ReadRequest(r)
		time.Sleep(limit)
		_, _ = io.WriteString(conn, plainAnswer)
		_, _ = io.Copy(io.Discard, conn)
	}
	for _, c := range []struct {
		name    string
		serve   func(net.Conn, *bufio.Reader)
		send    []string
		limits  func(*Config)
		stop    bool // a shutdown begins right after the requests
		drain   time.Duration
		want    string // the start of what the client gets
		end     string // and the end
		between [2]time.Duration
	}{
		{name: "idle", serve: never, limits: func(cfg *Config) { cfg.ReadTimeout = limit }, between: [2]time.Duration{limit * 9 / 10, 4 * limit}},
		{name: "idle with a part of a request", serve: never, send: []string{"", "GET http"}, limits: func(cfg *Config) { cfg.ReadTimeout = limit }, want: "HTTP/1.1 408 ", between: [2]time.Duration{limit * 9 / 10, 4 * limit}},
		{name: "no answer", serve: never, send: []string{get("Connection: close\r\n")}, limits: func(cfg *Config) { cfg.ResponseTimeout = limit }, want: "HTTP/1.1 504 ", between: [2]time.Duration{limit * 9 / 10, 4 * limit}},
		{name: "no answer to a plain request", serve: never, send: []string{get()}, limits: func(cfg *Config) { cfg.ResponseTimeout, cfg.ReadTimeout = limit, limit }, want: "HTTP/1.1 504 ", between: [2]time.Duration{limit * 18 / 10, 6 * limit}},
		{name: "half an answer", serve: half, send: []string{get()}, limits: func(cfg *Config) { cfg.ResponseTimeout = limit }, want: "HTTP/1.1 200 OK\r\n", end: "four", between: [2]time.Duration{limit * 14 / 10, 5 * limit}},
		{name: "a shutdown while idle", serve: never, stop: true, between: [2]time.Duration{0, limit}},
		{name: "a shutdown before the answer", serve: late, send: []string{get(), ""}, stop: true, want: "HTTP/1.1 200 OK\r\n", end: "Connection: close\r\n\r\nplain", between: [2]time.Duration{limit * 9 / 10, 4 * limit}},
		{name: "the end of a shutdown", serve: never, send: []string{get(), ""}, stop: true, drain: limit, between: [2]time.Duration{limit * 9 / 10, 4 * limit}},
	} {
		for _, loop := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, loop %t", c.name, loop), func(t *testing.T) {
				t.Parallel()
				drain := rawIOTimeout
				if c.drain > 0 {
					drain = c.drain
				}
				client, r, shutdown, served := joinedClient(t, loop, c.serve, c.limits, drain)
				start := time.Now()
				for _, part := range c.send {
					if part == "" {
						time.Sleep(relayPause)
					}
					_, _ = io.WriteString(client, part)
				}
				if c.stop {
					shutdown()
				}
				got, err := io.ReadAll(r)
				took := time.Since(start)
				if err != nil {
					t.Error(err)
				}
				if !strings.HasPrefix(string(got), c.want) || !strings.HasSuffix(string(got), c.end) || c.want == "" && len(got) > 0 {
					t.Errorf("the client got %q", got)
				}
				if took < c.between[0] || took > c.between[1] {
					t.Errorf("it took %v, want %v", took, c.between)
				}
				_ = client.Close()
				shutdown()
				waitServe(t, served, rawIOTimeout)
			})
		}
	}
}

// TestLoopRelayShortWrites has sockets that take only a part of a request and of
// an answer at first.
func TestLoopRelayShortWrites(t *testing.T) {
	body := strings.Repeat("0123456789abcdef", 1700)
	client, r, _, _ := joinedClient(t, true, func(conn net.Conn, r *bufio.Reader) {
		for range 2 {
			time.Sleep(5 * relayPause) // the buffers fill up
			req, err := http.ReadRequest(r)
			if err != nil {
				return
			}
			got, _ := io.ReadAll(req.Body)
			_, _ = io.WriteString(conn, answer("200 OK", "", string(got)))
		}
	}, nil, rawIOTimeout)
	for _, l := range tunnelLoops.all {
		l.mu.Lock()
		for _, joined := range l.slots {
			if joined != nil && joined.loop.relay != nil && joined.loop.relay.s.clientAddr == client.LocalAddr().String() {
				for _, fd := range joined.loop.fds {
					if errno := socketOption(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 1); errno != 0 {
						t.Error(errno)
					}
				}
			}
		}
		l.mu.Unlock()
	}
	_ = client.(*net.TCPConn).SetReadBuffer(1)
	for range 2 {
		if _, err := io.WriteString(client, post(len(body), body)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * relayPause)
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(got) != body {
			t.Errorf("the client got %d octets, %v; want %d", len(got), err, len(body))
		}
	}
}

// TestLoopRelayNeedsNoGoroutine holds the reason for requests in the loop, and
// that a client goes back to it after a request of another kind.
func TestLoopRelayNeedsNoGoroutine(t *testing.T) {
	client, r, _, _ := joinedClient(t, true, func(conn net.Conn, r *bufio.Reader) {
		for {
			if _, err := http.ReadRequest(r); err != nil {
				return
			}
			_, _ = io.WriteString(conn, plainAnswer)
		}
	}, nil, rawIOTimeout)
	exchange := func(request string) {
		t.Helper()
		_, _ = io.WriteString(client, request)
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	exchange(get())
	exchange(get("Pragma: x\r\n")) // a goroutine has to look at that
	if inLoop(client.LocalAddr()) {
		t.Error("the loop kept a request that is not plain")
	}
	exchange(get())
	exchange(get())
	waitInLoop(t, client.LocalAddr())
}
