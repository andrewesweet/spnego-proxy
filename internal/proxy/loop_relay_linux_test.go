package proxy

import (
	"bufio"
	"cmp"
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
	pause        = ""
)

func (t *tunnel) serves(client net.Addr) bool {
	if t == nil {
		return false
	}
	r, ok := t.loop.phase.(*loopRelay)
	return ok && r.s.clientAddr == client.String()
}

func inLoop(client net.Addr) bool {
	for _, l := range tunnelLoops.all {
		s := l.shared.lock()
		found := slices.ContainsFunc(s.slots, func(t *tunnel) bool {
			return t.serves(client)
		})
		l.shared.unlock()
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

type relayScript struct {
	name     string
	requests []string
	answers  [][]string
	early    int
	end      string
	limits   func(cfg *Config)
	stays    bool
}

func get(fields ...string) string {
	return "GET http://a.example/x HTTP/1.1\r\nHost: a.example\r\n" + strings.Join(fields, "") + "\r\n"
}

func post(length int, body string, fields ...string) string {
	return fmt.Sprintf("POST http://a.example/x HTTP/1.1\r\nHost: a.example\r\nContent-Length: %d\r\n%s\r\n%s", length, strings.Join(fields, ""), body)
}

func answerHead(size int) string {
	const start, end = "HTTP/1.1 200 OK\r\nX-Z: ", "\r\nX-A: b\r\nContent-Length: 4\r\n\r\n"
	return start + strings.Repeat("y", size-len(start)-len(end)) + end + "body"
}

func answer(status, fields, body string) string {
	return "HTTP/1.1 " + status + "\r\n" + fields + fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body)
}

var relayScripts = []relayScript{
	{name: "plain requests", stays: true, requests: []string{get(), get("X-A: b\r\n"), get()}, answers: [][]string{{plainAnswer}}},
	{name: "a body with its head", stays: true, requests: []string{post(4, "body"), get()}, answers: [][]string{{plainAnswer}}},
	{name: "an empty body", stays: true, requests: []string{post(0, ""), get()}, answers: [][]string{{plainAnswer}}},
	{name: "an answer in parts", stays: true, requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", pause, "one", pause, "two", pause, "xyz"}, {plainAnswer}}},
	{name: "an answer with fields", stays: true, requests: []string{get()}, answers: [][]string{{answer("404 Not Found", "Keep-Alive: x\r\nDate: today\r\nVia: 1.1 other\r\nProxy-Authenticate: Basic\r\n", "gone")}}},
	{name: "a body after its head", requests: []string{post(4, ""), pause, "bo", pause, "dy", get()}, answers: [][]string{{plainAnswer}}},
	{name: "a long answer", requests: []string{get(), get()}, answers: [][]string{{answer("200 OK", "", strings.Repeat("long ", 60_000))}, {plainAnswer}}},
	{name: "an answer larger than one read", requests: []string{get(), get()}, answers: [][]string{{answer("200 OK", "", strings.Repeat("x", 40_000))}, {plainAnswer}}},
	{name: "pipelined requests", requests: []string{get("X-N: 1\r\n") + get("X-N: 2\r\n") + post(3, "abc") + get("X-N: 4\r\n")}, answers: [][]string{{plainAnswer}}},
	{name: "a request before the answer to the last", requests: []string{get("X-N: 1\r\n"), pause, get("X-N: 2\r\n")}, answers: [][]string{{pause, pause, pause, plainAnswer}, {plainAnswer}}},
	{name: "interim answers", requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 103 Early Hints\r\nLink: a\r\n\r\n", pause, "HTTP/1.1 102 Processing\r\n\r\n" + plainAnswer}, {plainAnswer}}},
	{name: "Expect", requests: []string{post(4, "", "Expect: 100-continue\r\n"), pause, pause, "body"}, early: 1, answers: [][]string{{"HTTP/1.1 100 Continue\r\n\r\n", pause, pause, pause, plainAnswer}}},
	{name: "HEAD", requests: []string{"HEAD http://a.example/x HTTP/1.1\r\nHost: a.example\r\n\r\n", get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n"}, {plainAnswer}}},
	{name: "204", requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 204 No Content\r\n\r\n"}, {plainAnswer}}},
	{name: "304", requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 304 Not Modified\r\nContent-Length: 500\r\n\r\n"}, {plainAnswer}}},
	{name: "an answer that ends with its connection", end: "close", requests: []string{get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\n\r\nsome", pause, " bytes"}}},
	{name: "the same after a reset", end: "reset", requests: []string{get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\n\r\nsome", pause, pause}}},
	{name: "a chunked answer", requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", pause, "0\r\n\r\n"}, {plainAnswer}}},
	{name: "a chunked request", requests: []string{"POST http://a.example/x HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", pause, "0\r\n\r\n", get()}, answers: [][]string{{plainAnswer}}},
	{name: "407", requests: []string{get(), get()}, answers: [][]string{{upstream407WireResponse}, {plainAnswer}}},
	{name: "407 every time", requests: []string{get(), get(), get()}, answers: [][]string{{upstream407WireResponse}}},
	{name: "an answer before the end of the request", requests: []string{post(8, "half"), pause, pause, pause, "rest", get()}, early: 4, answers: [][]string{{plainAnswer}}},
	{name: "a refusal before the end of the request", end: "close", requests: []string{post(8, "half"), pause, pause, pause}, early: 4, answers: [][]string{{answer("413 Too Large", "Connection: close\r\n", "no")}}},
	{name: "bytes that nobody asked for", requests: []string{get(), pause, pause, get()}, answers: [][]string{{plainAnswer + "HTTP/1.1 200 OK\r\n"}, {plainAnswer}}},
	{name: "the same later", requests: []string{get(), pause, pause, pause, get()}, answers: [][]string{{plainAnswer, pause, "HTTP/1.1 200 OK\r\n"}, {plainAnswer}}},
	{name: "the server closes an idle connection", end: "close", requests: []string{get(), pause, pause, get()}, answers: [][]string{{plainAnswer}}},
	{name: "the server resets an idle connection", end: "reset", requests: []string{get(), pause, pause, get()}, answers: [][]string{{plainAnswer}}},
	{name: "no answer but the end", end: "close", requests: []string{get()}, answers: [][]string{{pause}}},
	{name: "no answer but a reset", end: "reset", requests: []string{get()}, answers: [][]string{{pause}}},
	{name: "half an answer and the end", end: "close", requests: []string{get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nfour"}}},
	{name: "half an answer, a pause and a reset", end: "reset", requests: []string{get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nfour", pause, pause}}},
	{name: "half a head and the end", end: "close", requests: []string{get()}, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-"}}},
	{name: "a head with bare LF", requests: []string{get(), get()}, answers: [][]string{{"HTTP/1.1 200 OK\nContent-Length: 2\n\nab"}, {plainAnswer}}},
	{name: "not HTTP", requests: []string{get()}, answers: [][]string{{"SSH-2.0-server\r\n\r\n"}}},
	{name: "the server wants to close", end: "close", requests: []string{get(), pause, get()}, answers: [][]string{{answer("200 OK", "Connection: close\r\n", "last")}}},
	{name: "the client wants to close", requests: []string{get("Connection: close\r\n"), pause, get()}, answers: [][]string{{plainAnswer}}},
	{name: "HTTP/1.0", requests: []string{"GET http://a.example/x HTTP/1.0\r\nHost: a.example\r\n\r\n"}, answers: [][]string{{plainAnswer}}},
	{name: "a request for the proxy to refuse", requests: []string{"GET /x HTTP/1.1\r\nHost: a.example\r\n\r\n"}, answers: [][]string{{plainAnswer}}},
	{name: "a loop of proxies", requests: []string{get("Via: 1.1 " + testPseudonym + "\r\n"), get()}, answers: [][]string{{plainAnswer}}},
	{name: "two lengths", requests: []string{"POST http://a.example/x HTTP/1.1\r\nHost: a.example\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab"}, answers: [][]string{{plainAnswer}}},
	{name: "a long head", requests: []string{get("X-Long: " + strings.Repeat("y", 9000) + "\r\n"), get()}, answers: [][]string{{plainAnswer}}},
	{name: "a long head of an answer", requests: []string{get(), get()}, answers: [][]string{{answer("200 OK", "X-Z: "+strings.Repeat("y", 4500)+"\r\nX-A: b\r\n", "body")}, {plainAnswer}}},
	{name: "a head of an answer that just fits", requests: []string{get(), get()}, answers: [][]string{{answerHead(4096)}, {plainAnswer}}},
	{name: "a head of an answer that just does not fit", requests: []string{get(), get()}, answers: [][]string{{answerHead(4097)}, {plainAnswer}}},
	{name: "empty line before the request", requests: []string{"\r\n" + get(), get()}, answers: [][]string{{plainAnswer}}},
	{name: "CONNECT", early: 1, requests: []string{"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n", pause, "through"}, answers: [][]string{{"HTTP/1.1 200 OK\r\n\r\n"}}},
	{name: "half a request", requests: []string{"GET http://a.exam"}, limits: func(cfg *Config) { cfg.ReadTimeout = 60 * time.Millisecond }, answers: [][]string{{plainAnswer}}},
	{name: "no answer in time", requests: []string{get(), get()}, limits: func(cfg *Config) { cfg.ResponseTimeout = 60 * time.Millisecond }, answers: [][]string{{pause, pause, pause, pause, pause, pause, pause}}},
	{name: "the rest of an answer not in time", requests: []string{get()}, limits: func(cfg *Config) { cfg.ResponseTimeout = 60 * time.Millisecond }, answers: [][]string{{"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nfour", pause, pause, pause, pause, pause, pause}}},
}

func TestLoopRelayMatchesGeneralPath(t *testing.T) {
	var logged lockedBuffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(before)
	scripts := slices.Clone(relayScripts)
	for at := 1; at < len(get()); at++ {
		scripts = append(scripts, relayScript{
			name: fmt.Sprintf("a request cut after %d octets", at), requests: []string{get()[:at], pause, get()[at:], get()}, answers: [][]string{{plainAnswer}},
		})
	}
	for at := 1; at < len(plainAnswer); at++ {
		scripts = append(scripts, relayScript{
			name: fmt.Sprintf("an answer cut after %d octets", at), requests: []string{get(), get()}, answers: [][]string{{plainAnswer[:at], pause, plainAnswer[at:]}, {plainAnswer}},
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

func randomRelayScripts(n int) (scripts []relayScript) {
	r := rand.New(rand.NewPCG(4, 4)) //nolint:gosec // the same ones each time
	for i := range n {
		s := relayScript{name: fmt.Sprintf("random %d", i), limits: func(cfg *Config) { cfg.ResponseTimeout = 300 * time.Millisecond }}
		for range 1 + r.IntN(6) {
			from := relayScripts[r.IntN(len(relayScripts))]
			if from.limits != nil || from.end != "" || from.early != 0 || strings.HasPrefix(from.requests[0], "CONNECT") {
				continue
			}
			s.requests = append(append(s.requests, from.requests...), pause)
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
		slices.Sort(head)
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
			if part == pause {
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
	n := relayClients.Add(1)
	host := fmt.Sprintf("127.1.%d.%d", n>>8, n&0xff)
	client, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(host)}, Timeout: rawIOTimeout}).DialContext(t.Context(), "tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	_ = client.SetDeadline(time.Now().Add(rawIOTimeout))
	r := bufio.NewReader(client)
	for range 2 {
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
		if part == pause {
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
	shutdown()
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

type joinedClient struct {
	loop   bool
	serve  func(net.Conn, *bufio.Reader)
	limits func(*Config)
	drain  time.Duration
	narrow bool

	net.Conn
	r        *bufio.Reader
	asked    chan struct{}
	shutdown func()
	served   <-chan struct{}
}

func (c *joinedClient) join(t *testing.T) {
	t.Helper()
	c.asked = make(chan struct{})
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		r := bufio.NewReader(conn)
		for range 2 {
			if _, err := http.ReadRequest(r); err != nil {
				return
			}
			_, _ = io.WriteString(conn, plainAnswer)
		}
		if _, err := r.Peek(1); err == nil {
			close(c.asked)
			c.serve(conn, r)
		}
	})
	if c.narrow {
		raw, err := upstream.ln.(*net.TCPListener).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		_ = raw.Control(func(fd uintptr) { _ = socketOption(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096) })
	}
	cfg := defaultTestConfig(upstream.Addr(), &stubTokenProvider{token: "tok"})
	if c.limits != nil {
		c.limits(&cfg)
	}
	if cfg.loopAfter = 1; !c.loop {
		cfg.loopAfter = math.MaxInt
	}
	var addr string
	addr, c.shutdown, c.served = startServeForTest(t, cfg, cmp.Or(c.drain, rawIOTimeout))
	c.Conn = dialRawClient(t, addr)
	c.r = bufio.NewReader(c.Conn)
	for range 2 {
		c.send(plainRequest)
		c.answer(t)
	}
	if !c.loop {
		return
	}
	waitInLoop(t, c.LocalAddr())
	for _, l := range tunnelLoops.all {
		s := l.shared.lock()
		for _, joined := range s.slots {
			if joined.serves(c.LocalAddr()) {
				for _, fd := range joined.loop.fds {
					if errno := socketOption(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 1); errno != 0 {
						t.Error(errno)
					}
				}
			}
		}
		l.shared.unlock()
	}
}

func (c *joinedClient) send(s string) { _, _ = io.WriteString(c.Conn, s) }

func (c *joinedClient) answer(t *testing.T) (status int, body string) {
	t.Helper()
	resp, err := http.ReadResponse(c.r, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	p, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(p)
}

func (c *joinedClient) waitOut(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(rawIOTimeout); inLoop(c.LocalAddr()); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the loop still has the client")
		}
	}
}

func answerNothing(net.Conn, *bufio.Reader) { time.Sleep(rawIOTimeout / 2) }

func TestLoopRelayClocks(t *testing.T) {
	const limit = 400 * time.Millisecond
	half := func(conn net.Conn, _ *bufio.Reader) {
		time.Sleep(limit / 2)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nfour")
		answerNothing(nil, nil)
	}
	late := func(conn net.Conn, r *bufio.Reader) {
		_, _ = http.ReadRequest(r)
		time.Sleep(limit)
		_, _ = io.WriteString(conn, plainAnswer)
		_, _ = r.Peek(1)
	}
	for _, c := range []struct {
		name   string
		serve  func(net.Conn, *bufio.Reader)
		send   string
		more   string
		limits func(*Config)
		stop   bool
		drain  time.Duration
		want   string
		end    string
		after  float64
	}{
		{name: "idle", limits: func(cfg *Config) { cfg.ReadTimeout = limit }, after: 1},
		{name: "idle with a part of a request", more: "GET http", limits: func(cfg *Config) { cfg.ReadTimeout = limit }, want: "HTTP/1.1 408 ", after: 1},
		{name: "no answer", send: get("Connection: close\r\n"), limits: func(cfg *Config) { cfg.ResponseTimeout = limit }, want: "HTTP/1.1 504 ", after: 1},
		{name: "no answer to a plain request", send: get(), limits: func(cfg *Config) { cfg.ResponseTimeout, cfg.ReadTimeout = limit, limit }, want: "HTTP/1.1 504 ", after: 2},
		{name: "half an answer", serve: half, send: get(), limits: func(cfg *Config) { cfg.ResponseTimeout = limit }, want: "HTTP/1.1 200 OK\r\n", end: "four", after: 1.5},
		{name: "a shutdown while idle", stop: true, after: 0},
		{name: "a shutdown before the answer", serve: late, send: get(), stop: true, want: "HTTP/1.1 200 OK\r\n", end: "Connection: close\r\n\r\nplain", after: 1},
		{name: "the end of a shutdown", send: get(), stop: true, drain: limit, after: 1},
	} {
		for _, loop := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, loop %t", c.name, loop), func(t *testing.T) {
				t.Parallel()
				client := &joinedClient{loop: loop, serve: c.serve, limits: c.limits, drain: c.drain}
				if c.serve == nil {
					client.serve = answerNothing
				}
				client.join(t)
				start := time.Now()
				client.send(c.send)
				if c.more != "" {
					time.Sleep(relayPause)
					client.send(c.more)
				}
				if c.stop {
					if c.send != "" {
						<-client.asked
					}
					client.shutdown()
				}
				got, err := io.ReadAll(client.r)
				took := float64(time.Since(start)) / float64(limit)
				if err != nil {
					t.Error(err)
				}
				if !strings.HasPrefix(string(got), c.want) || !strings.HasSuffix(string(got), c.end) || c.want == "" && len(got) > 0 {
					t.Errorf("the client got %q", got)
				}
				if took < c.after-0.1 || took > c.after+0.7 {
					t.Errorf("it took %.2f limits, want %.1f", took, c.after)
				}
				_ = client.Close()
				client.shutdown()
				waitServe(t, client.served, rawIOTimeout)
			})
		}
	}
}

func TestLoopRelayShutdownInAnswer(t *testing.T) {
	for _, loop := range []bool{true, false} {
		t.Run(fmt.Sprintf("loop %t", loop), func(t *testing.T) {
			t.Parallel()
			finish := make(chan struct{})
			client := &joinedClient{loop: loop, serve: func(conn net.Conn, r *bufio.Reader) {
				_, _ = http.ReadRequest(r)
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
				<-finish
				_, _ = io.WriteString(conn, "b")
				_, _ = r.Peek(1)
			}}
			client.join(t)
			client.send(get())
			resp, err := http.ReadResponse(client.r, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if _, err := io.ReadFull(resp.Body, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			client.shutdown()
			time.Sleep(3 * relayPause)
			close(finish)
			if rest, err := io.ReadAll(resp.Body); err != nil || string(rest) != "b" {
				t.Errorf("the rest is %q, %v", rest, err)
			}
			waitServe(t, client.served, rawIOTimeout/4)
		})
	}
}

func TestLoopRelayShortRequest(t *testing.T) {
	body := strings.Repeat("0123456789abcdef", 1700)
	for _, refuse := range []bool{false, true} {
		for _, loop := range []bool{true, false} {
			t.Run(fmt.Sprintf("refuse %t, loop %t", refuse, loop), func(t *testing.T) {
				t.Parallel()
				goOn, end := make(chan struct{}), make(chan struct{})
				client := &joinedClient{loop: loop, narrow: true, serve: func(conn net.Conn, r *bufio.Reader) {
					req, err := http.ReadRequest(r)
					if err != nil {
						return
					}
					<-goOn
					if refuse {
						_, _ = io.WriteString(conn, answer("413 Too Large", "Connection: close\r\n", "no"))
						<-end
						return
					}
					got, _ := io.ReadAll(req.Body)
					_, _ = io.WriteString(conn, answer("200 OK", "", string(got)))
					_, _ = r.Peek(1)
				}}
				client.join(t)
				defer close(end)
				client.send(post(len(body), body))
				<-client.asked
				if loop {
					client.waitOut(t)
				}
				close(goOn)
				_ = client.SetReadDeadline(time.Now().Add(rawIOTimeout / 2))
				status, got := client.answer(t)
				if refuse && status != http.StatusRequestEntityTooLarge || !refuse && (status != http.StatusOK || got != body) {
					t.Errorf("the client got %d with %d octets", status, len(got))
				}
			})
		}
	}
}

func TestLoopRelayShortAnswer(t *testing.T) {
	body := func(n int) string { return strings.Repeat(fmt.Sprintf("%016d", n), 1700) }
	answered := make(chan struct{})
	client := &joinedClient{loop: true, serve: func(conn net.Conn, r *bufio.Reader) {
		for n := 0; ; n++ {
			if _, err := http.ReadRequest(r); err != nil {
				return
			}
			_, _ = io.WriteString(conn, answer("200 OK", "", body(n)))
			answered <- struct{}{}
		}
	}}
	client.join(t)
	sent := 0
	for ; sent < 1000 && inLoop(client.LocalAddr()); sent++ {
		client.send(get())
		select {
		case <-answered:
		case <-time.After(10 * relayPause):
		}
	}
	client.waitOut(t)
	go func() {
		for range answered { //nolint:revive // the server goes on
		}
	}()
	for n := range sent {
		if status, got := client.answer(t); status != http.StatusOK || got != body(n) {
			t.Fatalf("answer %d has the status %d and %d octets, %.32q", n, status, len(got), got)
		}
	}
	_ = client.Close()
}

func TestLoopRelayNeedsNoGoroutine(t *testing.T) {
	client := &joinedClient{loop: true, serve: func(conn net.Conn, r *bufio.Reader) {
		for {
			if _, err := http.ReadRequest(r); err != nil {
				return
			}
			_, _ = io.WriteString(conn, plainAnswer)
		}
	}}
	client.join(t)
	exchange := func(request string) {
		t.Helper()
		client.send(request)
		client.answer(t)
	}
	exchange(get())
	exchange(get("Pragma: x\r\n"))
	if inLoop(client.LocalAddr()) {
		t.Error("the loop kept a request that is not plain")
	}
	exchange(get())
	exchange(get())
	waitInLoop(t, client.LocalAddr())
}

func TestLoopHandsOverAHalfSentRequest(t *testing.T) {
	client, near := tcpPair(t)
	server, upstream := tcpPair(t)
	defer near.Close()     //nolint:errcheck // end of the test
	defer upstream.Close() //nolint:errcheck // end of the test
	go func() {
		if _, err := http.ReadRequest(bufio.NewReader(upstream)); err == nil {
			_, _ = io.WriteString(upstream, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}
	}()
	s := newClientSession(t.Context(), near, Config{Pseudonym: testPseudonym})
	s.proxyConn = newResponseConn(newDirectConn(server), 0)
	r := &loopRelay{s: s}
	head := []byte("GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n")
	if !rewriteRequest(&s.cfg, head, &r.fast) {
		t.Fatal("the loop does not take this request")
	}
	r.headLen = r.fast.headLen
	out := *r.fast.out
	_, _ = s.proxyConn.Write(out[:9])
	r.toServer = out[9:]
	if !r.finish() {
		t.Error("the connection of the client ends")
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(resp.Body); string(body) != "ok" || err != nil {
		t.Errorf("got %q, %v", body, err)
	}
	_ = resp.Body.Close()
}

func TestLoopSeesTheEndOfAnIdleServerConnection(t *testing.T) {
	const request = "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n"
	for _, way := range []struct {
		name         string
		before, with bool
	}{{"in an earlier turn", true, false}, {"in the turn of the request", false, true}, {"not at all", false, false}} {
		t.Run(way.name, func(t *testing.T) {
			l := newHeldLoop(t)
			r := l.holdRelay(t, time.Minute)
			l.turn(0)
			r.t.halves[1].readable = false // as after an answer
			if way.before {
				_ = closeWrite(r.server)
				waitForEnd(t, r.t.halves[1].src.(*loopSocket))
				l.turn(0)
			}
			r.request(t, request)
			if way.with {
				_ = closeWrite(r.server)
				waitForEnd(t, r.t.halves[1].src.(*loopSocket))
			}
			l.turn(0)
			_ = r.server.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, _ := r.server.Read(make([]byte, 1))
			if ended := way.before || way.with; (n > 0) == ended {
				t.Errorf("the request went out: %v", n > 0)
			}
		})
	}
}

func TestLoopLooksAtTheServerWhenNewsIsLeftInEpoll(t *testing.T) {
	l := newHeldLoop(t)
	r := l.holdRelay(t, time.Minute)
	l.turn(0)
	r.t.halves[1].readable = false // as after an answer
	r.request(t, "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n")
	other := &tunnel{}
	other.loop.slot = l.shared.value.takeSlot(nil)
	for range eventBatch - 1 {
		_, conn := tcpPair(t)
		s, err := takeSocket(conn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		other.loop.fds[0] = s.number()
		if err := l.control(syscall.EPOLL_CTL_ADD, other, 0, syscall.EPOLLOUT); err != nil {
			t.Fatal(err)
		}
	}
	_ = closeWrite(r.server)
	waitForEnd(t, r.t.halves[1].src.(*loopSocket))
	l.turn(0)
	_ = r.server.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _ := r.server.Read(make([]byte, 1)); n > 0 {
		t.Error("the request went to a server connection that had ended")
	}
}

func waitForEnd(t *testing.T, s *loopSocket) {
	t.Helper()
	for end := time.Now().Add(rawIOTimeout); peekSocket(uintptr(s.fd)) == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no end of the server connection")
		}
	}
}
