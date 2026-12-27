// Command traceref is a small proxy that keeps the tunnel rules of
// lab/spec/rules/tunnel.md, and with -fault breaks one of them on purpose. It
// exists only to test `lab trace`: the tool must accept it without a fault and
// reject it with one. It takes the flags of the real proxies, knows CONNECT
// only, and its tokens are random bytes and no Kerberos.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// Faults that -fault can plant, and the rule that each breaks.
var faults = map[string]string{
	"first-fin":    "TUNNEL-14: closes both connections on the first end of sending",
	"lose-held":    "TUNNEL-15: discards what it holds when a side aborts",
	"early-bytes":  "TUNNEL-10: sends the client's early bytes before the 200",
	"end-early":    "TUNNEL-14: passes on the end before the last bytes",
	"miss-abort":   "TUNNEL-15: does not see an abort while its buffer is full",
	"idle-up-only": "TUNNEL-16: only bytes from the client restart the idle clock",
	"shared-clock": "TUNNEL-16: reverse traffic restarts the clock of a blocked write",
	"cut-fin":      "TUNNEL-9: ends a cut refusal with FIN",
	"inject":       "TUNNEL-11: writes an error message into the tunnel",
	"lost-retry":   "TUNNEL-7: repeats a CONNECT that was lost",
	"no-drain":     "TUNNEL-8: closes at once after a refusal",
	"nothing":      "TUNNEL-12: opens tunnels and moves no byte",
	"one-loop":     "TUNNEL-12: a blocked write stops the other direction",
	"keep-far":     "TUNNEL-15: waits for R when the client is gone",
	"outlive":      "TUNNEL-17: does not end at D",
	"no-dial-time": "TUNNEL-6: no limit for the connection attempt",
}

const (
	limitF = 5 * time.Second
	limitB = 64 << 10
)

type config struct {
	addr, proxy, noproxy, ports, ca, fault       string
	useTLS                                       bool
	readTimeout, dial, response, idle, drainTime time.Duration
}

type server struct {
	config
	tls  *tls.Config
	stop chan struct{} // closed by the signal to stop
	busy sync.WaitGroup
	cuts sync.Map // clients whose refusal is not whole yet
}

func main() {
	var c config
	fs := flag.NewFlagSet("traceref", flag.ExitOnError)
	fs.StringVar(&c.addr, "addr", "127.0.0.1:8080", "")
	fs.StringVar(&c.proxy, "proxy", "", "")
	fs.StringVar(&c.noproxy, "noproxy", "", "")
	fs.StringVar(&c.ports, "connect-ports", "443", "")
	fs.StringVar(&c.ca, "upstream-ca", "", "")
	fs.BoolVar(&c.useTLS, "upstream-tls", false, "")
	fs.DurationVar(&c.dial, "dial-timeout", 30*time.Second, "")
	fs.DurationVar(&c.response, "response-timeout", 5*time.Minute, "")
	fs.DurationVar(&c.idle, "idle-timeout", 5*time.Minute, "")
	fs.DurationVar(&c.drainTime, "drain-timeout", 30*time.Second, "")
	fs.StringVar(&c.fault, "fault", "", "plant this fault")
	for _, name := range []string{"config", "user", "realm", "password-file", "spn"} {
		fs.String(name, "", "ignored")
	}
	_ = fs.Parse(os.Args[1:])
	if _, ok := faults[c.fault]; c.fault != "" && !ok {
		fmt.Fprintln(os.Stderr, "unknown fault", c.fault)
		os.Exit(2)
	}
	s := &server{config: c, stop: make(chan struct{})}
	if c.useTLS {
		pem, err := os.ReadFile(c.ca)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		host, _, _ := net.SplitHostPort(c.proxy)
		s.tls = &tls.Config{RootCAs: pool, ServerName: host}
	}
	ln, err := net.Listen("tcp", c.addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigs
		close(s.stop)
		_ = ln.Close()
		if c.fault == "outlive" {
			return
		}
		time.AfterFunc(c.drainTime, func() {
			s.cuts.Range(func(conn, _ any) bool {
				_ = conn.(*net.TCPConn).SetLinger(0)
				return true
			})
			os.Exit(0)
		})
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			break
		}
		s.busy.Go(func() { s.serve(conn.(*net.TCPConn)) })
	}
	s.busy.Wait()
}

func (s *server) stopped() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

// aborted reports whether the kernel has an error for a connection. It neither
// reads nor takes the error away, so it works while a buffer is full. The state
// of the socket would not do: after both ends it is closed too, and the last
// bytes may still wait in it.
func aborted(c *net.TCPConn) bool {
	sc, err := c.SyscallConn()
	if err != nil {
		return true
	}
	bad := false
	err = sc.Control(func(fd uintptr) {
		const pollErr = 8
		p := struct {
			fd              int32
			events, revents int16
		}{fd: int32(fd)}
		var now syscall.Timespec
		_, _, e := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&p)), 1, uintptr(unsafe.Pointer(&now)), 0, 0, 0)
		bad = e == 0 && p.revents&pollErr != 0
	})
	return bad || err != nil
}

// eofConn tells a FIN without close_notify, which crypto/tls reports as a
// proper end, from that end.
type eofConn struct {
	net.Conn
	eof atomic.Bool
}

func (c *eofConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.EOF) {
		c.eof.Store(true)
	}
	return n, err
}

// peer is one side of an exchange with everything read from it and not yet
// passed on.
type peer struct {
	raw  *net.TCPConn
	conn net.Conn
	r    io.Reader

	below *eofConn // under TLS

	held     []byte
	ended    bool // its end of sending was read
	gone     bool // it has aborted
	finished bool // the proxy has ended its sending to it
	closed   bool
}

func (p *peer) tls12() bool {
	tc, ok := p.conn.(*tls.Conn)
	return ok && tc.ConnectionState().Version == tls.VersionTLS12
}

func (p *peer) endWrite() {
	if p.finished || p.closed {
		return
	}
	p.finished = true
	if tc, ok := p.conn.(*tls.Conn); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = p.raw.CloseWrite()
}

func (p *peer) close() {
	if !p.closed {
		p.closed = true
		_ = p.raw.Close()
	}
}

func (p *peer) reset() {
	_ = p.raw.SetLinger(0)
	p.close()
}

// exchange is one CONNECT.
type exchange struct {
	s      *server
	mu     sync.Mutex
	cond   *sync.Cond
	client *peer
	far    *peer
	open   bool
	over   bool
	last   time.Time     // of any progress in the tunnel
	wrote  [2]time.Time  // start of the write clocks: up, down
	left   chan struct{} // closed when the client has aborted
}

func (s *server) serve(c *net.TCPConn) {
	x := &exchange{s: s, client: &peer{raw: c, conn: c}, left: make(chan struct{})}
	x.cond = sync.NewCond(&x.mu)
	defer c.Close()
	br := bufio.NewReaderSize(c, 8<<10)
	head, err := readHead(br)
	if err != nil {
		return
	}
	// A read buffer of its own would hold bytes that an abort then loses.
	rest, _ := br.Peek(br.Buffered())
	x.client.r = io.MultiReader(bytes.NewReader(slices.Clone(rest)), c)
	if s.stopped() {
		return
	}
	go x.readClient()
	line, fields := split(head)
	parts := strings.Fields(line)
	if len(parts) != 3 || parts[0] != "CONNECT" {
		x.refuse(400, "http_request_error", "")
		return
	}
	host, port, ok := target(parts[1])
	cl, te := fields["content-length"], fields["transfer-encoding"]
	if !ok || len(te) > 0 || len(cl) > 1 || len(cl) == 1 && cl[0] != "0" {
		x.refuse(400, "http_request_error", "")
		return
	}
	if s.ports != "*" && !slices.Contains(strings.Split(s.ports, ","), port) {
		x.refuse(403, "http_request_denied", "")
		return
	}
	x.route(net.JoinHostPort(host, port), parts[1])
}

func readHead(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		line, err := r.ReadString('\n')
		b.WriteString(line)
		if err != nil {
			return b.String(), err
		}
		if line == "\r\n" {
			return b.String(), nil
		}
	}
}

func split(head string) (string, map[string][]string) {
	lines := strings.Split(strings.TrimRight(head, "\r\n"), "\r\n")
	fields := map[string][]string{}
	for _, l := range lines[1:] {
		if k, v, ok := strings.Cut(l, ":"); ok {
			k = strings.ToLower(k)
			fields[k] = append(fields[k], strings.TrimSpace(v))
		}
	}
	return lines[0], fields
}

func target(t string) (host, port string, ok bool) {
	i := strings.LastIndexByte(t, ':')
	if i <= 0 || strings.ContainsAny(t, "/@?#") {
		return "", "", false
	}
	host, port = t[:i], t[i+1:]
	for _, c := range port {
		if c < '0' || c > '9' {
			return "", "", false
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", "", false
	}
	return host, strconv.Itoa(n), true
}

// readClient fills the client's buffer from the CONNECT on, and sees its abort
// at any time.
func (x *exchange) readClient() { x.read(x.client) }

// read moves bytes from a side into its buffer, up to B.
func (x *exchange) read(p *peer) {
	buf := make([]byte, 32<<10)
	for {
		x.mu.Lock()
		for len(p.held) >= limitB && !p.closed {
			x.cond.Wait()
		}
		room := limitB - len(p.held)
		x.mu.Unlock()
		n, err := p.r.Read(buf[:min(len(buf), max(room, 1))])
		x.mu.Lock()
		if p.closed {
			x.mu.Unlock()
			return
		}
		if n > 0 && x.s.fault != "nothing" {
			if len(p.held) == 0 {
				x.wrote[x.index(p)] = time.Now()
			}
			p.held = append(p.held, buf[:n]...)
			if x.s.fault != "idle-up-only" || p == x.client {
				x.last = time.Now()
			}
			if x.s.fault == "shared-clock" {
				x.wrote[0], x.wrote[1] = time.Now(), time.Now()
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && !(p.below != nil && p.below.eof.Load()) {
				p.ended = true
				if p == x.far && p.tls12() {
					// Reply, discard and close in one step.
					p.endWrite()
					p.close()
					x.client.held = nil
				}
			} else {
				x.abort(p)
			}
		}
		x.cond.Broadcast()
		x.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (x *exchange) index(p *peer) int {
	if p == x.client {
		return 0
	}
	return 1
}

// abort marks a side as gone. The lock is held.
func (x *exchange) abort(p *peer) {
	if p.gone {
		return
	}
	p.gone = true
	p.close()
	if x.s.fault == "lose-held" {
		p.held = nil
	}
	if x.s.fault == "inject" && x.open && p == x.far {
		_, _ = x.client.conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
	}
	if p == x.client {
		close(x.left)
	}
}

func (x *exchange) route(address, asked string) {
	s := x.s
	stop := make(chan struct{})
	defer close(stop)
	go func() { // sees the abort of a client whose buffer is full
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			x.mu.Lock()
			if !x.client.closed && s.fault != "miss-abort" && aborted(x.client.raw) {
				x.abort(x.client)
				x.cond.Broadcast()
			}
			x.mu.Unlock()
		}
	}()
	if s.noproxy == "*" {
		far, cause := x.dial(address, nil)
		if cause != "" {
			x.refuseFor(cause)
			return
		}
		if far != nil {
			x.tunnel(far, "HTTP/1.1 200 Connection established\r\n\r\n")
		}
		return
	}
	for ask := 1; ; ask++ {
		far, cause := x.dial(s.proxy, s.tls)
		if cause != "" {
			x.refuseFor(cause)
			return
		}
		if far == nil {
			return
		}
		again := x.ask(far, asked, ask)
		if !again {
			return
		}
	}
}

// dial connects to the far side. It returns nil and no cause if the client left.
func (x *exchange) dial(address string, conf *tls.Config) (*peer, string) {
	type result struct {
		p   *peer
		err error
	}
	limit := x.s.dial
	if x.s.fault == "no-dial-time" {
		limit = time.Hour
	}
	started := time.Now()
	d := net.Dialer{Timeout: limit, Cancel: x.left} //nolint:staticcheck // the shortest way to cancel here
	c, err := d.Dial("tcp", address)
	select {
	case <-x.left:
		if err == nil {
			_ = c.Close()
		}
		return nil, ""
	default:
	}
	if err != nil {
		var dns *net.DNSError
		var t net.Error
		switch {
		case errors.As(err, &dns):
			return nil, "dns_error"
		case errors.As(err, &t) && t.Timeout():
			return nil, "connection_timeout"
		case errors.Is(err, syscall.ECONNREFUSED):
			return nil, "connection_refused"
		case errors.Is(err, syscall.ECONNRESET):
			return nil, "connection_terminated" // lost after the handshake
		}
		return nil, "destination_ip_unroutable"
	}
	raw := c.(*net.TCPConn)
	p := &peer{raw: raw, conn: raw}
	if conf != nil {
		below := &eofConn{Conn: raw}
		tc := tls.Client(below, conf)
		_ = raw.SetDeadline(started.Add(limit))
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			var t net.Error
			switch {
			case errors.As(err, &t) && t.Timeout():
				return nil, "connection_timeout"
			case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
				return nil, "connection_terminated"
			}
			return nil, "tls_protocol_error"
		}
		_ = raw.SetDeadline(time.Time{})
		p.conn, p.below = tc, below
	}
	p.r = p.conn
	return p, ""
}

// deadlined restarts R before each read.
type deadlined struct {
	c net.Conn
	d time.Duration
}

func (r deadlined) Read(p []byte) (int, error) {
	if r.d > 0 {
		_ = r.c.SetReadDeadline(time.Now().Add(r.d))
	}
	return r.c.Read(p)
}

// ask sends the CONNECT and acts on the answer. It returns true if the CONNECT
// has to be sent once more over a new connection.
func (x *exchange) ask(far *peer, asked string, number int) bool {
	s := x.s
	defer func() {
		if !x.open {
			far.close()
		}
	}()
	quit := make(chan struct{})
	settled := sync.OnceFunc(func() { close(quit) })
	defer settled()
	go func() {
		select {
		case <-x.left:
			if s.fault != "keep-far" {
				_ = far.raw.SetReadDeadline(time.Now())
				far.raw.Close()
			}
		case <-quit:
		}
	}()
	token := make([]byte, 48)
	_, _ = rand.Read(token)
	req := "CONNECT " + asked + " HTTP/1.1\r\nHost: " + asked + "\r\nProxy-Authorization: Negotiate " +
		base64.StdEncoding.EncodeToString(token) + "\r\n\r\n"
	if s.fault == "early-bytes" {
		time.Sleep(time.Millisecond)
		x.mu.Lock()
		req += string(x.client.held)
		x.client.held = nil
		x.mu.Unlock()
	}
	if _, err := io.WriteString(far.conn, req); err != nil {
		x.refuseFor("connection_terminated")
		return false
	}
	br := bufio.NewReaderSize(deadlined{far.conn, s.response}, 8<<10)
	for {
		head, err := readHead(br)
		if err != nil {
			var t net.Error
			switch {
			case errors.As(err, &t) && t.Timeout():
				x.refuseFor("connection_read_timeout")
			case s.fault == "lost-retry" && number == 1:
				return true
			default:
				x.refuseFor("connection_terminated")
			}
			return false
		}
		line, fields := split(head)
		parts := strings.Fields(line)
		status := 0
		if len(parts) > 1 && (parts[0] == "HTTP/1.1" || parts[0] == "HTTP/1.0") {
			status, _ = strconv.Atoi(parts[1])
		}
		cl, te := fields["content-length"], fields["transfer-encoding"]
		badLength := len(cl) > 1
		switch {
		case status < 100 || status > 599 || status == 101,
			parts[0] == "HTTP/1.0" && len(te) > 0,
			status/100 != 2 && badLength:
			x.refuseFor("http_protocol_error")
			return false
		case status < 200:
			continue
		case status/100 == 2:
			if s.stopped() {
				x.refuse(503, "", "")
				return false
			}
			_ = far.conn.SetReadDeadline(time.Time{})
			// What came behind the header section is payload already.
			rest, _ := br.Peek(br.Buffered())
			far.r = io.MultiReader(bytes.NewReader(slices.Clone(rest)), far.conn)
			settled() // from here on an abort starts a final drain
			x.tunnel(far, "HTTP/1.1 "+strings.Join(parts[1:], " ")+"\r\n\r\n")
			return false
		case status == 407 && number == 1:
			return true
		case status == 407:
			x.refuse(502, "", "; received-status=407")
			return false
		}
		x.pass(far, br, line, fields)
		return false
	}
}

func (x *exchange) refuseFor(cause string) {
	select {
	case <-x.left:
		return
	default:
	}
	status := 502
	if strings.HasSuffix(cause, "timeout") {
		status = 504
	}
	x.refuse(status, cause, "")
}

// refuse answers with an error of the proxy's own.
func (x *exchange) refuse(status int, cause, extra string) {
	if cause != "" {
		extra = "; error=" + cause + extra
	}
	body := "refused\n"
	msg := fmt.Sprintf("HTTP/1.1 %d Refused\r\nProxy-Status: traceref%s\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", status, extra, len(body), body)
	_ = x.client.raw.SetWriteDeadline(time.Now().Add(limitF))
	if _, err := io.WriteString(x.client.conn, msg); err != nil {
		x.client.reset()
		return
	}
	x.drainClient()
}

// drainClient ends the proxy's sending, and discards what the client sends.
func (x *exchange) drainClient() {
	if x.s.fault == "no-drain" {
		x.client.close()
		return
	}
	_ = x.client.raw.CloseWrite()
	deadline := time.Now().Add(limitF)
	x.mu.Lock()
	defer x.mu.Unlock()
	for !x.client.ended && !x.client.gone && time.Now().Before(deadline) {
		x.client.held = nil
		x.cond.Broadcast()
		x.mu.Unlock()
		time.Sleep(2 * time.Millisecond)
		x.mu.Lock()
	}
	x.client.close()
	x.cond.Broadcast()
}

// pass sends the upstream's refusal on, in the framing that it has.
func (x *exchange) pass(far *peer, br *bufio.Reader, line string, fields map[string][]string) {
	var b strings.Builder
	b.WriteString(line + "\r\nConnection: close\r\n")
	left := int64(-1)
	chunked := len(fields["transfer-encoding"]) > 0
	if chunked {
		b.WriteString("Transfer-Encoding: chunked\r\n")
	} else if v := fields["content-length"]; len(v) == 1 {
		left, _ = strconv.ParseInt(v[0], 10, 64)
		fmt.Fprintf(&b, "Content-Length: %d\r\n", left)
	}
	b.WriteString("\r\n")
	send := func(p []byte) bool {
		_ = x.client.raw.SetWriteDeadline(time.Now().Add(limitF))
		_, err := x.client.conn.Write(p)
		return err == nil
	}
	if !send([]byte(b.String())) {
		x.client.reset()
		return
	}
	whole := false
	x.s.cuts.Store(x.client.raw, true)
	defer x.s.cuts.Delete(x.client.raw)
	switch {
	case chunked:
		whole = passChunks(br, send)
	default:
		buf := make([]byte, 16<<10)
		for left != 0 {
			n := len(buf)
			if left > 0 {
				n = int(min(left, int64(n)))
			}
			n, err := br.Read(buf[:n])
			if n > 0 && !send(buf[:n]) {
				break
			}
			if left > 0 {
				left -= int64(n)
			}
			if err != nil {
				whole = left < 0 && errors.Is(err, io.EOF)
				break
			}
		}
		whole = whole || left == 0
	}
	far.close()
	if !whole && x.s.fault != "cut-fin" {
		x.client.reset()
		return
	}
	x.s.cuts.Delete(x.client.raw)
	x.drainClient()
}

func passChunks(br *bufio.Reader, send func([]byte) bool) bool {
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return false
		}
		n, err := strconv.ParseInt(strings.TrimSpace(line), 16, 32)
		if err != nil {
			return false
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			return false
		}
		if !send(append([]byte(line), buf...)) {
			return false
		}
		if n == 0 {
			return true
		}
	}
}

// tunnel relays both directions until a rule ends it.
func (x *exchange) tunnel(far *peer, head string) {
	x.mu.Lock()
	if x.client.gone {
		far.close()
		x.mu.Unlock()
		return
	}
	x.far, x.open, x.last = far, true, time.Now()
	x.wrote = [2]time.Time{x.last, x.last}
	x.mu.Unlock()
	go x.read(far)
	var wg sync.WaitGroup
	wg.Go(func() { x.write(x.client, far, "") })
	wg.Go(func() { x.write(far, x.client, head) })
	x.watch()
	wg.Wait()
}

// write passes on what one side sent to the other.
func (x *exchange) write(from, to *peer, first string) {
	for {
		x.mu.Lock()
		for first == "" && len(from.held) == 0 && !from.gone && !x.over && !to.closed && (!from.ended || to.tls12()) {
			// TLS 1.2 would turn the client's end into the end of the answer, so
			// that end stays here.
			x.cond.Wait()
		}
		if x.over || to.closed {
			x.mu.Unlock()
			return
		}
		if first == "" && len(from.held) == 0 || from.ended && x.s.fault == "end-early" && first == "" {
			to.endWrite() // everything is passed on
			x.cond.Broadcast()
			x.mu.Unlock()
			return
		}
		chunk := []byte(first)
		if first == "" {
			chunk = slices.Clone(from.held[:min(len(from.held), 16<<10)])
		}
		x.mu.Unlock()
		n, err := x.push(to, chunk)
		x.mu.Lock()
		if n > 0 {
			if first != "" {
				first = first[n:]
			} else {
				from.held = from.held[min(n, len(from.held)):]
				if x.s.fault != "idle-up-only" || from == x.client {
					x.last = time.Now()
				}
			}
			x.wrote[x.index(from)] = time.Now()
		}
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			x.abort(to)
		}
		x.cond.Broadcast()
		x.mu.Unlock()
	}
}

var loop sync.Map // one-loop: the lock of each exchange

// push writes for a short time only, so that every caller sees a change of the
// exchange soon. A TLS link cannot take half a record, so there it waits.
func (x *exchange) push(to *peer, chunk []byte) (int, error) {
	if x.s.fault == "one-loop" {
		mu, _ := loop.LoadOrStore(x, &sync.Mutex{})
		mu.(*sync.Mutex).Lock()
		defer mu.(*sync.Mutex).Unlock()
		var n int
		for n < len(chunk) {
			_ = to.raw.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
			m, err := to.conn.Write(chunk[n:])
			n += m
			x.mu.Lock()
			over := x.over || to.closed
			x.mu.Unlock()
			if over || err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				return n, err
			}
		}
		return n, nil
	}
	if to.conn == net.Conn(to.raw) {
		_ = to.raw.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	}
	return to.conn.Write(chunk)
}

// watch looks at the clocks and at the ends, and closes both connections when
// a rule says so.
func (x *exchange) watch() {
	s := x.s
	var drain time.Time // start of the final drain
	var living *peer
	for {
		time.Sleep(2 * time.Millisecond)
		x.mu.Lock()
		now := time.Now()
		c, f := x.client, x.far
		full := func(p *peer) bool { return len(p.held) >= limitB }
		for _, p := range []*peer{c, f} {
			if !p.closed && !(s.fault == "miss-abort" && (full(c) || full(f))) && aborted(p.raw) {
				x.abort(p)
			}
		}
		if living == nil {
			switch {
			case c.gone:
				living, drain = f, now
			case f.gone, f.closed && c.finished:
				living, drain = c, now
			}
		}
		over := c.closed && f.closed
		if living != nil {
			// The proxy still takes what the living side sends, to discard it.
			living.held = nil
			over = over || now.Sub(drain) >= limitF || living.finished && living.ended
		} else {
			over = over || c.finished && f.finished && len(c.held) == 0 && len(f.held) == 0 && !f.tls12()
			if s.idle > 0 {
				over = over || now.Sub(x.last) >= s.idle ||
					len(c.held) > 0 && now.Sub(x.wrote[0]) >= s.idle || len(f.held) > 0 && now.Sub(x.wrote[1]) >= s.idle
			}
			over = over || s.fault == "first-fin" && (c.ended || f.ended)
		}
		if over {
			x.over = true
			c.close()
			f.close()
		}
		x.cond.Broadcast()
		x.mu.Unlock()
		if over {
			return
		}
	}
}
