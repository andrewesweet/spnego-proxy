// Command traceref is a small proxy that keeps the rules of lab/spec/rules, and
// with -fault breaks one of them on purpose. With -variant it keeps them in
// another way. It exists only to test `lab trace`: the tool must accept it
// without a fault, whatever the variant, and reject it with one. It takes the
// flags of the real proxies. It knows CONNECT, and other
// requests with at most a Content-Length.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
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
	"refusal-stale":       "TUNNEL-9: fails to restart F when a blocked refusal makes progress",
	"refusal-wait":        "TUNNEL-9: never times out a blocked refusal",
	"fifo-stop":           "TUNNEL-17: waits for a password pipe beyond shutdown",
	"fifo-block":          "BREAKER-10: waits for a password pipe with a usable ticket",
	"reset-deadline":      "LIBRARY-4: gives a second server a fresh L",
	"count-failover":      "LIBRARY-4: counts the first failed dial as another attempt",
	"error-failover":      "LIBRARY-4: treats a KDC error reply as a connection failure",
	"head-no-clock":       "TUNNEL-16: ignores the write clock for the agreement",
	"head-stale":          "TUNNEL-16: passing part of the agreement does not restart the write clock",
	"head-idle":           "TUNNEL-16: passing part of the agreement restarts the idle clock",
	"head-abort":          "TUNNEL-4: abandons the held agreement on far abort",
	"empty-refresh":       "BREAKER-6: starts a refresh that can replace nothing",
	"expiry-again":        "BREAKER-16: gives a cold request a second attempt after expiry",
	"refresh-replaced":    "BREAKER-16: refreshes a ticket already replaced",
	"refresh-tokenless":   "BREAKER-16: refreshes on a tokenless GET",
	"refresh-kept":        "BREAKER-16: judges a tokenless GET by the ticket of the request before it",
	"extend-pause":        "BREAKER-15: restarts the pause at a void",
	"missing-void":        "BREAKER-8: counts no failure without the file",
	"forget-doubt":        "BREAKER-7: drops doubt when login is barred",
	"forget-rejection":    "BREAKER-5: forgets the rejected value",
	"agreement-empty":     "TUNNEL-4: drops the received fields",
	"agreement-reverse":   "TUNNEL-4: reverses the received field lines",
	"agreement-option":    "TUNNEL-4: ignores Connection options",
	"agreement-auth":      "TUNNEL-4: forwards Proxy-Authentication-Info",
	"agreement-framing":   "TUNNEL-4: forwards Transfer-Encoding",
	"agreement-no-date":   "TUNNEL-4: leaves out the missing Date",
	"agreement-via-first": "TUNNEL-4: puts its Via first",
	"zero-read":           "HTTP-10: zero expires at the start of the request",
	"zero-dial":           "HTTP-10: zero expires at the start of the handshake",

	"log-as-type":         "LIBRARY: logs the login encryption type but hides the empty service list",
	"log-remote-type":     "LIBRARY: reports only a KDC type error for an empty service list",
	"silent-types":        "LIBRARY: omits the local report for an empty service list",
	"repeat-config-login": "LIBRARY: repeats the login on an empty service list",
	"accept-invalid":      "LIBRARY: accepts any certificate",
	"dns-only":            "LIBRARY: requires a DNS SAN for IP addresses",
	"exact-san":           "LIBRARY: requires an exact DNS SAN even for a wildcard",
	"extend-roots":        "LIBRARY: adds the bundle to the default roots",
	"first-kdc":           "LIBRARY: abandons the list on a connection failure",
	"first-root":          "LIBRARY: loads only the first CA",
	"ignore-as-list":      "LIBRARY: falls back to AES256 on an empty AS list",
	"ignore-map":          "LIBRARY: asks the login realm for every service",
	"future-skew":         "LIBRARY: checks only future grant times",
	"as-only-skew":        "LIBRARY: checks only login grant times",
	"self-signed-only":    "LIBRARY: requires a self-signed anchor",
	"two-second-floor":    "LIBRARY: gives the first address at least two seconds if available",
	"ignore-skew":         "LIBRARY: ignores the configured KDC tolerance",
	"ignore-tgs-list":     "LIBRARY: falls back to AES256 on an empty TGS list",
	"ip-sni":              "LIBRARY: sends a name for an IP address",
	"name-first":          "LIBRARY: tries only the first address",
	"name-literal":        "LIBRARY: requires a numeric host",
	"name-relative":       "LIBRARY: strips the final dot",
	"name-search":         "LIBRARY: forces an absolute lookup",
	"name-v4":             "LIBRARY: dials IPv4 only",
	"race-families":       "LIBRARY: races both address families with no head start",
	"no-sni":              "LIBRARY: omits SNI for a DNS host",
	"reject-chain":        "LIBRARY: rejects intermediate certificates",
	"suffix-first":        "LIBRARY: takes a suffix over the exact mapping",
	"wide-as":             "LIBRARY: adds AES128 to the AS list",
	"wide-tgs":            "LIBRARY: adds AES128 to the TGS list",

	"close-error":  "HTTP-14: closes after every local refusal",
	"first-fin":    "TUNNEL-14: closes both connections on the first end of sending",
	"lose-held":    "TUNNEL-15: discards what it holds when a side aborts",
	"early-bytes":  "TUNNEL-10: sends the client's early bytes before the 200",
	"end-early":    "TUNNEL-14: passes on the end before the last bytes",
	"miss-abort":   "TUNNEL-15: does not see an abort while its buffer is full",
	"idle-up-only": "TUNNEL-16: only bytes from the client restart the idle clock",
	"tls-wakes":    "TUNNEL-16: a TLS record without payload restarts the idle clock",
	"shared-clock": "TUNNEL-16: reverse traffic restarts the clock of a blocked write",
	"cut-fin":      "TUNNEL-9: ends a cut refusal with FIN",
	"inject":       "TUNNEL-11: writes an error message into the tunnel",
	"lost-retry":   "TUNNEL-7: repeats a CONNECT that was lost",
	"no-drain":     "TUNNEL-8: closes at once after a refusal",
	"urgent-waits": "TUNNEL-12: does not read behind an urgent mark until more bytes come",
	"urgent-tick":  "TUNNEL-12: a clock of 500 ms has to run before it reads behind an urgent mark",
	"urgent-ends":  "TUNNEL-12: takes an urgent mark for the end of sending",
	"nothing":      "TUNNEL-12: opens tunnels and moves no byte",
	"one-loop":     "TUNNEL-12: a blocked write stops the other direction",
	"hoard":        "TUNNEL-13: takes from the far side what it gets, without a bound",
	"keep-far":     "TUNNEL-15: waits for R when the client is gone",
	"outlive":      "TUNNEL-17: does not end at D",
	"no-dial-time": "TUNNEL-6: no limit for the connection attempt",

	"cut-end":       "TUNNEL-15, 16: ends a cut tunnel with FIN",
	"rash-reset":    "TUNNEL-15, 16: resets before everything is acknowledged",
	"no-cut-limit":  "TUNNEL-15, 16: waits for acknowledgements without a limit",
	"deadline-fin":  "TUNNEL-17: ends open tunnels with FIN at D",
	"stop-drop":     "TUNNEL-17: the signal refuses admitted CONNECTs",
	"zero-drain":    "TUNNEL-17: takes a drain timeout of 0 for no limit",
	"busy-clocks":   "TUNNEL-16, 17: looks at T and D only when no tunnel moves a byte",
	"tls12-outlive": "TUNNEL-17: D waits for the final drain after the end of a TLS 1.2 upstream",
	"count-sending": "HTTP-10: R runs while the server takes the request",
	"third-connect": "TUNNEL-7: tries again after a second 407",
	"decline":       "TUNNEL-7: answers a 407 with a refusal",
	"same-token":    "TUNNEL-7: sends the first token again",
	"bare":          "TUNNEL-7: the first CONNECT has no token",
	"no-setup":      "TUNNEL-6: no limit for the set-up",
	"setup-restart": "TUNNEL-6: a 407 starts S anew",
	"setup-early":   "TUNNEL-6: S counts from the connection",
	"late-room":     "TUNNEL-16: passes held bytes on after T when room comes",
	"loose-length":  "TUNNEL-5: does not see that a single Content-Length is no number",
	"no-commit":     "TUNNEL-4: a target that aborts right after its agreement gets a 502",
	"minus-drain":   "HTTP-10: starts with a negative drain timeout",
	"setup-407":     "TUNNEL-6: names the 407 when S has passed",
	"mute":          "TUNNEL-9: says nothing about the origin of a refusal",
	"drop-members":  "TUNNEL-9: removes the upstream's members of Proxy-Status",
	"keep-hop":      "TUNNEL-9: passes on a Proxy-Status that Connection names",
	"half-free":     "TUNNEL-19: a half-closed tunnel takes no place",
	"idle-free":     "TUNNEL-19: a client that sends nothing takes no place",
	"no-log":        "TUNNEL-20: writes no line when a tunnel closes",
	"log-twice":     "TUNNEL-20: writes two lines",
	"wrong-reason":  "TUNNEL-20: every tunnel is completed",
	"count-held":    "TUNNEL-20: counts bytes that it received and not only what it passed on",

	"burst-retry":        "BREAKER-2: after a failed attempt those who waited make another one",
	"setup-kills":        "BREAKER-3: an attempt ends when one of its requests leaves or meets S",
	"no-refresh":         "BREAKER-6, 16: no request causes a refresh",
	"path-refresh":       "BREAKER-6: a request waits for the replacement of an old TGT",
	"old-tgt":            "BREAKER-6: uses an old TGT and does not replace it",
	"skip-way":           "BREAKER-6: a declined renewal ends the attempt",
	"background":         "BREAKER-6: a clock replaces the TGT",
	"keep-retired":       "BREAKER-7: sends a TGT again that the KDC has refused",
	"unreached":          "BREAKER-8: does not count an attempt that reached no KDC",
	"count-missing":      "BREAKER-8: a missing password is a failure",
	"count-refusals":     "BREAKER-8, 9: a refusal is a failure",
	"old-service":        "BREAKER-10: keeps the old service ticket when a new one is granted",
	"same-authenticator": "BREAKER-11: sends one token with every request",
	"retry-after":        "BREAKER-13: sets Retry-After to zero",
	"no-proof-limit":     "BREAKER-15: nothing limits the proofs",
	"prove-again":        "BREAKER-4: makes a second proof when the KDC does not answer the first",
	"refund-lost":        "BREAKER-15: a proof without an answer does not count",
	"short-pause":        "BREAKER-15: the pause lasts a quarter of Z",
	"count-accepted":     "BREAKER-15: accepted proofs count too",
	"edit-clears":        "BREAKER-15: a new password clears the proof count",
	"refresh-each":       "BREAKER-16: each 407 asks for a new service ticket",
	"drop-ticket":        "BREAKER-16: a 407 drops the service ticket",
	"reuse-refused":      "BREAKER-10: asks for a credential on an authenticated connection",
	"plain-again":        "BREAKER-16: sends a GET again after a 407",
}

// Variants that -variant can choose, and the freedom that each uses.
var variants = map[string]string{
	"buffer-get":    "TUNNEL-4: queues the last 256 KiB of a GET ahead of a pipelined CONNECT answer",
	"no-ack":        "TUNNEL-15, 16: cannot ask its TCP for acknowledgements, and waits for F",
	"no-ack-far":    "TUNNEL-15, 16: the same, but only towards the far side",
	"early-retire":  "BREAKER-6: stops to use each ticket at 5/6 of its lifetime",
	"short-kdc":     "BREAKER-3: gives a silent KDC up after 350 ms",
	"slow-kdc":      "BREAKER-3: tries a KDC that it does not reach, or that says nothing, for 11 s",
	"old-tgt":       "BREAKER-3, 6: goes on with the old TGT when a login or a renewal gets no answer",
	"udp-copy":      "BREAKER-15: sends a copy of each proof over UDP too, and counts it",
	"urgent-inline": "TUNNEL-11: keeps an urgent octet at its place",
	"host-upper":    "TUNNEL-4: sends the host in capitals and the port with a leading zero",
	"late-log":      "TUNNEL-20: writes the line 1.7 s after the end, but before its own",
}

const (
	limitF = 5 * time.Second
	limitB = 64 << 10
)

type config struct {
	addr, allow, proxy, noproxy, ports, ca, fault, variant string

	useTLS, insecure                      bool
	read, dial, response, idle, drainTime time.Duration
	setup                                 time.Duration
	maxConns                              int
	*auth
}

type server struct {
	config
	tls  *tls.Config
	stop chan struct{} // closed by the signal to stop
	dead chan struct{} // closed at D
	busy sync.WaitGroup
	cuts sync.Map // clients whose refusal is not whole yet

	tunnels       sync.Map     // the open ones, by exchange
	watched       atomic.Int64 // how many of them there are
	moved         atomic.Int64 // when one of them passed on a byte, for the busy-clocks fault
	places, slots chan struct{}
	turned        atomic.Bool // for the full-next fault
	log           *slog.Logger
}

func main() {
	c := config{auth: &auth{}}
	fs := flag.NewFlagSet("spnego-proxy", flag.ContinueOnError)
	fs.StringVar(&c.addr, "addr", "127.0.0.1:8080", "")
	fs.StringVar(&c.proxy, "proxy", "", "")
	fs.StringVar(&c.noproxy, "noproxy", "", "")
	fs.StringVar(&c.ports, "connect-ports", "443", "")
	fs.StringVar(&c.ca, "upstream-ca", "", "")
	fs.BoolVar(&c.insecure, "upstream-tls-insecure", false, "")
	fs.BoolVar(&c.useTLS, "upstream-tls", false, "")
	fs.DurationVar(&c.read, "read-timeout", 30*time.Second, "")
	fs.DurationVar(&c.dial, "dial-timeout", 30*time.Second, "")
	fs.DurationVar(&c.response, "response-timeout", 5*time.Minute, "")
	fs.DurationVar(&c.idle, "idle-timeout", 5*time.Minute, "")
	fs.DurationVar(&c.drainTime, "drain-timeout", 30*time.Second, "")
	fs.DurationVar(&c.setup, "tunnel-setup-timeout", 10*time.Minute, "")
	fs.StringVar(&c.allow, "allowed-ips", "", "")
	fs.IntVar(&c.maxConns, "max-conns", 512, "")
	fs.StringVar(&c.fault, "fault", "", "plant this fault")
	fs.StringVar(&c.variant, "variant", "", "use this freedom of the rules")
	fs.StringVar(&c.user, "user", "", "")
	fs.StringVar(&c.realm, "realm", "", "")
	fs.StringVar(&c.file, "password-file", "", "")
	fs.StringVar(&c.spn, "spn", "", "")
	conf := fs.String("config", "", "")
	fs.IntVar(&c.n, "cb-threshold", 3, "")
	fs.DurationVar(&c.c, "cb-timeout", 30*time.Second, "")
	fs.IntVar(&c.m, "password-tries", 4, "")
	fs.DurationVar(&c.z, "password-pause", 17*time.Minute, "")
	fs.BoolVar(new(bool), "debug", false, "")
	fs.Usage = func() {
		if c.fault == "flag-limits" {
			fs.Lookup("password-tries").DefValue = "5"
		}
		fmt.Fprintln(os.Stderr, "Usage of spnego-proxy:")
		fs.PrintDefaults()
	}
	names := fs.Bool("names", false, "print the faults and the variants, and end")
	err := fs.Parse(os.Args[1:])
	c.auth.fault, c.auth.variant = c.fault, c.variant
	switch {
	case errors.Is(err, flag.ErrHelp):
		return
	case err != nil:
		os.Exit(1)
	case *names:
		printNames()
		return
	case c.drainTime < 0 && c.fault != "minus-drain", c.read < 0, c.dial < 0, c.response < 0, c.idle < 0, c.setup < 0, c.c < 0:
		fmt.Fprintln(os.Stderr, "negative duration")
		os.Exit(1)
	case c.badLimits():
		fmt.Fprintln(os.Stderr, "-password-tries is 0 to 4294967295, and -password-pause is more than 0")
		fs.Usage()
		os.Exit(1)
	}
	if _, ok := faults[c.fault]; c.fault != "" && !ok {
		fmt.Fprintln(os.Stderr, "unknown fault", c.fault)
		os.Exit(2)
	}
	if _, ok := variants[c.variant]; c.variant != "" && !ok {
		fmt.Fprintln(os.Stderr, "unknown variant", c.variant)
		os.Exit(2)
	}
	c.log = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := errors.Join(c.setUp(c.proxy), c.configure(*conf)); err != nil && c.noproxy != "*" {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	s := &server{config: c, stop: make(chan struct{}), dead: make(chan struct{}), log: c.log}
	if c.maxConns > 0 {
		s.places = make(chan struct{}, c.maxConns)
		q := 64
		if c.fault == "full-extra" {
			q++
		}
		s.slots = make(chan struct{}, c.maxConns+q)
	}
	if c.useTLS {
		host, _, _ := net.SplitHostPort(c.proxy)
		s.tls = &tls.Config{ServerName: host, InsecureSkipVerify: c.insecure || c.fault == "accept-invalid"}
		if c.ca != "" {
			data, err := os.ReadFile(c.ca)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			pool := x509.NewCertPool()
			if c.fault == "extend-roots" {
				pool, _ = x509.SystemCertPool()
			}
			if c.fault == "first-root" {
				b, _ := pem.Decode(data)
				if b != nil {
					data = pem.EncodeToMemory(b)
				}
			}
			if !pool.AppendCertsFromPEM(data) {
				fmt.Fprintln(os.Stderr, "no CA certificate")
				os.Exit(1)
			}
			s.tls.RootCAs = pool
		}
		switch c.fault {
		case "no-sni":
			s.tls.ServerName = ""
			s.tls.InsecureSkipVerify = true
		case "ip-sni":
			if net.ParseIP(host) != nil {
				s.tls.ServerName = "proxy.test"
				s.tls.InsecureSkipVerify = true
			}
		case "self-signed-only":
			s.tls.VerifyConnection = func(cs tls.ConnectionState) error {
				for _, chain := range cs.VerifiedChains {
					root := chain[len(chain)-1]
					if root.CheckSignatureFrom(root) == nil {
						return nil
					}
				}
				return errors.New("no self-signed anchor")
			}
		case "reject-chain", "exact-san", "dns-only":
			s.tls.VerifyConnection = func(cs tls.ConnectionState) error {
				if c.fault == "reject-chain" && len(cs.PeerCertificates) > 1 ||
					c.fault == "exact-san" && !slices.Contains(cs.PeerCertificates[0].DNSNames, host) ||
					c.fault == "dns-only" && net.ParseIP(host) != nil {
					return errors.New("rejected server identity")
				}
				return nil
			}
		}
	}
	ln, err := net.Listen("tcp", c.addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	s.log.Info("listening", "addr", ln.Addr().String(), "via_pseudonym", "traceref")
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigs
		if s.fault == "full-stop-early" {
			os.Exit(0)
		}
		close(s.stop)
		_ = ln.Close()
		if c.fault == "outlive" || c.fault == "fifo-stop" || c.fault == "zero-drain" && c.drainTime == 0 {
			return
		}
		time.AfterFunc(max(c.drainTime, 0), s.deadline)
	}()
	for s.take() {
		conn, err := ln.Accept()
		if err != nil {
			break
		}
		s.busy.Go(func() {
			c := conn.(*net.TCPConn)
			if s.slots != nil {
				defer func() { <-s.slots }()
			}
			defer c.Close()
			x := &exchange{s: s, client: &peer{raw: c, conn: c}, left: make(chan struct{}), halt: make(chan struct{})}
			x.cond = sync.NewCond(&x.mu)
			if s.blocked(c) && s.fault != "full-allow" {
				x.client.r = c
				go x.readClient()
				x.refuse(403, "http_request_denied", "")
				return
			}
			if !x.place() {
				return
			}
			if s.fault == "idle-free" {
				x.free()
			}
			s.serve(x)
			x.free()
		})
	}
	s.busy.Wait()
}

// free gives the place of a client back, once.
func (x *exchange) free() {
	if x.s.places != nil && !x.freed.Swap(true) {
		<-x.s.places
	}
}

// overlooksClocks reports whether a proxy with the busy-clocks fault is too busy
// for its clocks.
func (s *server) overlooksClocks() bool {
	return s.fault == "busy-clocks" && time.Since(time.Unix(0, s.moved.Load())) < 100*time.Millisecond
}

// drainsTLS12 reports whether a client connection is left of a tunnel that a
// TLS 1.2 upstream has ended.
func (s *server) drainsTLS12() bool {
	var found bool
	s.tunnels.Range(func(key, _ any) bool {
		x := key.(*exchange)
		x.mu.Lock()
		defer x.mu.Unlock()
		found = found || x.reason == "completed" && x.far.tls12() && !x.client.closed
		return !found
	})
	return found
}

// deadline is D: every connection that is left is closed, and that of a cut
// tunnel is reset.
func (s *server) deadline() {
	for s.overlooksClocks() || s.fault == "tls12-outlive" && s.drainsTLS12() {
		time.Sleep(5 * time.Millisecond)
	}
	close(s.dead)
	s.cuts.Range(func(conn, _ any) bool {
		_ = conn.(*net.TCPConn).SetLinger(0)
		return true
	})
	// The copies of a busy tunnel hold its lock most of the time, so each tunnel
	// waits for its own.
	var ending sync.WaitGroup
	s.tunnels.Range(func(key, _ any) bool {
		ending.Go(func() { s.cutAtD(key.(*exchange)) })
		return true
	})
	ending.Wait()
	os.Exit(0)
}

// over reports whether D has passed. The copies stop then: with hundreds of busy
// tunnels each cut would wait for all of them.
func (s *server) over() bool {
	select {
	case <-s.dead:
		return true
	default:
		return false
	}
}

func (s *server) cutAtD(x *exchange) {
	x.mu.Lock()
	if x.reason == "" {
		x.reason = "shutdown"
	}
	for _, p := range []*peer{x.client, x.far} {
		if x.reason != "completed" && s.fault != "deadline-fin" {
			p.reset()
		}
		p.close()
	}
	x.cond.Broadcast()
	x.mu.Unlock()
	select {
	case <-x.logged:
	case <-time.After(100 * time.Millisecond):
	}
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
	eof  atomic.Bool
	woke func() // tls-wakes: octets have come
}

func (c *eofConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.woke != nil {
		c.woke()
	}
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
	if !p.closed {
		_ = p.raw.SetLinger(0)
		p.close()
	}
}

// dead reports whether an end that was read is what a reset leaves. A write that
// fails takes the error away, and the next read then says EOF.
func (p *peer) dead() bool {
	sc, err := p.raw.SyscallConn()
	if err != nil {
		return true
	}
	var info [8]byte
	size := uint32(len(info))
	_ = sc.Control(func(fd uintptr) {
		_, _, _ = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_INFO,
			uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&size)), 0)
	})
	const closed = 7
	return info[0] == closed && !p.finished
}

// unsent returns the bytes that the peer's TCP has not acknowledged.
func (p *peer) unsent() int {
	sc, err := p.raw.SyscallConn()
	if err != nil {
		return 0
	}
	var n int32
	_ = sc.Control(func(fd uintptr) {
		const siocOutQ = 0x5411
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, siocOutQ, uintptr(unsafe.Pointer(&n)))
	})
	return int(n)
}

// exchange is one client session, ending at the latest with a CONNECT.
type exchange struct {
	s      *server
	mu     sync.Mutex
	cond   *sync.Cond
	client *peer
	far    *peer
	open   bool
	last   time.Time     // of any progress in the tunnel
	wrote  [2]time.Time  // start of the write clocks: up, down
	left   chan struct{} // closed when the client has aborted

	// Set only while processing a complete non-CONNECT request.
	pendingGET       string // unread by the client, queued before the next response
	idlePlain        *peer  // authenticated upstream, only used by serve
	canReuse         bool
	reusedAfterError bool
	noBody           bool // the answer to a HEAD ends at its head

	had     credential    // of the last transmission
	halt    chan struct{} // closed with left, and when S has passed
	halted  bool
	late    bool   // S has passed before the outcome
	settled bool   // the outcome is known, so S has no say any more
	target  string // as the client wrote it
	stage   string // what S would name
	setup   *time.Timer
	freed   atomic.Bool

	reason string    // why the tunnel ended
	cut    time.Time // when that was
	head   bool      // the 2xx is not passed on yet
	busy   [2]bool   // a write is running: up, down
	passed [2]int64

	stalled [2]int64 // for slow-relay
	sample  []byte   // for log-payload
	got     [2]int64
	logged  chan struct{}
}

// stopWork ends whatever the exchange waits for. The lock is held.
func (x *exchange) stopWork() {
	if !x.halted {
		x.halted = true
		close(x.halt)
	}
}

// admit starts S.
func (x *exchange) admit() {
	if x.s.setup <= 0 || x.s.fault == "no-setup" || x.setup != nil {
		return
	}
	x.setup = time.AfterFunc(x.s.setup, func() {
		x.mu.Lock()
		defer x.mu.Unlock()
		if !x.settled {
			x.late = true
			x.stopWork()
		}
	})
}

// settle ends S. It returns false if S or the client was first.
func (x *exchange) settle() bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.halted {
		return false
	}
	x.settled = true
	return true
}

func (x *exchange) enter(stage string) {
	x.mu.Lock()
	x.stage = stage
	x.mu.Unlock()
}

func (x *exchange) closeIdle() {
	if x.idlePlain != nil {
		x.idlePlain.close()
		x.idlePlain = nil
	}
}

func (s *server) serve(x *exchange) {
	defer x.closeIdle()
	c := x.client.raw
	defer c.Close()
	if s.fault == "setup-early" {
		x.admit()
	}
	if s.read > 0 || s.fault == "zero-read" {
		_ = c.SetReadDeadline(time.Now().Add(s.read))
	}
	// Stop also wakes an idle client whose place was granted just
	// before the signal. An admitted exchange keeps its own clocks.
	ready := make(chan struct{})
	go func() {
		select {
		case <-s.stop:
			select {
			case <-ready:
				return
			default:
			}
			_ = c.SetReadDeadline(time.Now())
		case <-ready:
		}
	}()
	br := bufio.NewReaderSize(c, 8<<10)
	head, err := readHead(br)
	close(ready)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	// A read buffer of its own would hold bytes that an abort then loses.
	rest, _ := br.Peek(br.Buffered())
	x.client.r = io.MultiReader(bytes.NewReader(slices.Clone(rest)), s.urgent(c))
	if s.stopped() {
		return
	}
	go x.readClient()
	line, fields := split(head)
	for {
		method, u, ok := s.plain(line, fields)
		if !ok {
			break
		}
		if method == "TRACE" && terminal(fields) {
			x.echo(head, u)
			return
		}
		if n, ok := longContent(fields); ok {
			x.upload(method, line, u, fields, n)
			return
		}
		body, ok := x.content(fields)
		if !ok {
			x.refuse(400, "http_request_error", "")
			return
		}
		x.canReuse = persists(line, fields)
		x.reusedAfterError = false
		keep := x.get(method, line, u, fields, body)
		x.canReuse = false
		if !keep && !x.reusedAfterError {
			return
		}
		if head, ok = x.nextHead(); !ok || s.stopped() {
			return
		}
		x.mu.Lock()
		x.settled = false
		x.mu.Unlock()
		line, fields = split(head)
	}
	parts := strings.Split(line, " ")
	x.noBody = false
	x.closeIdle()
	// A local OPTIONS can check that a refusal left the connection usable.
	if len(parts) == 3 && parts[0] == "OPTIONS" && slices.Equal(fields["max-forwards"], []string{"0"}) {
		_, _ = io.WriteString(x.client.conn, "HTTP/1.1 200 OK\r\nAllow: GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS, TRACE, CONNECT\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 0\r\n\r\n")
		x.drainClient()
		return
	}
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
	x.target = parts[1]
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

// fieldLines says that every line after the first is a field with a proper name.
func fieldLines(head string) bool {
	for _, l := range strings.Split(strings.TrimRight(head, "\r\n"), "\r\n")[1:] {
		if name, _, ok := strings.Cut(l, ":"); !ok || name == "" || strings.ContainsAny(name, " \t") {
			return false
		}
	}
	return true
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
	for !x.s.over() {
		x.mu.Lock()
		for len(p.held) >= limitB && !p.closed && !(x.s.fault == "hoard" && p == x.far) {
			x.cond.Wait()
		}
		room := limitB - len(p.held)
		if x.s.fault == "hoard" && p == x.far {
			room = len(buf)
		}
		x.mu.Unlock()
		n, err := p.r.Read(buf[:min(len(buf), max(room, 1))])
		x.mu.Lock()
		if x.open {
			x.got[x.index(p)] += int64(n)
		}
		if p.closed && !(p.gone && n > 0) { // what was read before an abort is still passed on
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
			if errors.Is(err, io.EOF) && !(p.below != nil && p.below.eof.Load()) && !p.dead() {
				p.ended = true
				if x.s.fault == "half-free" && x.open {
					x.free()
				}
				if p == x.far && p.tls12() && !x.timed() { // after T it is only discarded
					// Reply, discard and close in one step.
					if x.s.fault != "tls12-no-reply" {
						p.endWrite()
					}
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
		x.stopWork()
	}
	if x.open {
		x.end(map[bool]string{true: "client_aborted", false: "remote_aborted"}[p == x.client])
	}
}

// end cuts or completes the tunnel. The first reason stays. The lock is held.
func (x *exchange) end(reason string) {
	if x.reason == "" {
		x.reason, x.cut = reason, time.Now()
	}
}

func (x *exchange) route(address, asked string) {
	s := x.s
	x.admit()
	if x.setup != nil {
		defer x.setup.Stop()
	}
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
		if far != nil && x.settle() {
			x.tunnel(far, "HTTP/1.1 200 Connection established\r\n\r\n")
		}
		return
	}
	for ask := 1; ; ask++ {
		if s.fault != "bare" && !x.credential(ask) {
			return
		}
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
		if s.fault == "decline" {
			x.refuse(502, "proxy_internal_error", "; received-status=407")
			return
		}
		if s.fault == "setup-restart" && x.setup != nil {
			x.setup.Reset(s.setup)
		}
	}
}

// credential gets the token for a transmission. If there is none, it refuses the
// request and returns false.
func (x *exchange) credential(number int) bool {
	s := x.s
	x.enter("proxy_internal_error")
	var c credential
	var ok bool
	switch {
	case number == 1:
		c, ok = s.auth.get(x.halt)
	case s.fault == "same-token":
		return true
	default:
		c, ok = s.auth.again(x.had, x.halt)
	}
	if ok {
		x.had = c
		return true
	}
	if x.lateCause() != "" {
		x.refuseFor("")
		return false
	}
	extra := ""
	if number > 1 {
		extra = "; received-status=407"
	}
	x.settle()
	if x.gone() {
		return false
	}
	if number > 1 {
		x.refuseWith(502, "proxy_internal_error", extra, "", c.why)
	} else {
		x.missing(c)
	}
	return false
}

func (x *exchange) gone() bool {
	select {
	case <-x.left:
		return true
	default:
		return false
	}
}

// get serves a request that is no CONNECT. It returns true if the client's
// connection may carry another one.
func (x *exchange) get(method, line string, u uri, fields map[string][]string, body []byte) bool {
	s := x.s
	x.noBody = method == "HEAD"
	if s.noproxy == "*" {
		return x.direct(method, u, fields, body)
	}
	for ask := 1; ; ask++ {
		far := x.idlePlain
		x.idlePlain = nil
		reused := far != nil
		if !reused {
			far = x.plainDial(ask)
			if far == nil {
				return false
			}
		} else if s.fault == "reuse-refused" && !x.credential(ask) {
			far.close()
			return false
		}
		defer func() {
			if far != x.idlePlain {
				far.close()
			}
		}()
		began := time.Now()
		n, err := io.WriteString(far.conn, x.plainHead(method, line, u, fields, len(body), reused)+string(body))
		if err != nil {
			if reused && n == 0 {
				far.close()
				ask = 0 // this request now needs a token
				continue
			}
			x.lost(far, err)
			return false
		}
		if s.fault == "count-sending" && s.response > 0 && time.Since(began) > s.response {
			x.refuse(504, "connection_read_timeout", "")
			return false
		}
		br := bufio.NewReaderSize(deadlined{far.conn, s.response}, 8<<10)
		head, err := readHead(br)
		if err != nil {
			x.lost(far, err)
			return false
		}
		answer, got := split(head)
		if parts := strings.Fields(answer); len(parts) < 2 || parts[1] != "407" {
			return x.pass(far, br, answer, got, persists(line, fields))
		}
		if s.fault == "plain-again" && ask == 1 {
			continue
		}
		if reused && s.fault == "refresh-tokenless" {
			s.auth.mu.Lock()
			s.auth.start(true)
			s.auth.mu.Unlock()
		} else if !reused || s.fault == "refresh-kept" {
			s.auth.denied(x.had)
		}
		x.refuse(502, "proxy_internal_error", "; received-status=407")
		return false
	}
}

// plainDial opens a connection for a plain request that needs a token.
func (x *exchange) plainDial(ask int) *peer {
	s := x.s
	var far *peer
	var cause string
	if s.variant == "dial-first" {
		far, cause = x.dial(s.proxy, s.tls)
	}
	if !x.credential(ask) {
		if far != nil {
			far.close()
		}
		return nil
	}
	if s.fault == "fake-hit" && !x.had.was {
		_, _ = io.WriteString(x.client.conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
		return nil
	}
	if s.fault == "reject-grant" && x.had.was {
		x.refuse(403, "http_request_denied", "")
		return nil
	}
	if s.variant != "dial-first" {
		far, cause = x.dial(s.proxy, s.tls)
	}
	if far == nil {
		x.refuseFor(cause)
	}
	return far
}

// dialSerial gives each remaining address a share of the time left after
// lookup. Go's serial dialler can spend the whole of a short limit on one.
func (x *exchange) dialSerial(host, port string, end time.Time) (net.Conn, error) {
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	go func() {
		select {
		case <-x.halt:
			cancel()
		case <-ctx.Done():
		}
	}()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, &net.DNSError{Name: host, Err: "no addresses"}
	}
	for i, ip := range ips {
		share := time.Until(end) / time.Duration(len(ips)-i)
		if x.s.fault == "two-second-floor" {
			share = max(share, 2*time.Second)
		}
		d := net.Dialer{Timeout: share}
		var conn net.Conn
		conn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, err
}

// dialRace starts both families together. Wait for both results so
// the losing connection reaches its listener even on a fast loopback.
func dialRace(d net.Dialer, address string) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, 2)
	for _, network := range []string{"tcp4", "tcp6"} {
		go func() {
			c, err := d.Dial(network, address)
			results <- result{c, err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil {
		return second.conn, second.err
	}
	if second.conn != nil {
		_ = second.conn.Close()
	}
	return first.conn, nil
}

// dial connects to the far side. It returns nil and no cause if the client left.
func (x *exchange) dial(address string, conf *tls.Config) (*peer, string) {
	limit := x.s.dial
	if x.s.fault == "no-dial-time" {
		limit = time.Hour
	}
	x.enter("connection_timeout")
	started := time.Now()
	d := net.Dialer{Timeout: limit, Cancel: x.halt} //nolint:staticcheck // the shortest way to cancel here
	network := "tcp"
	host, port, _ := net.SplitHostPort(address)
	if net.ParseIP(host) == nil {
		switch x.s.fault {
		case "name-literal":
			return nil, "dns_error"
		case "name-search":
			address = net.JoinHostPort(host+".", port)
		case "name-relative":
			address = net.JoinHostPort(strings.TrimSuffix(host, "."), port)
		case "name-first":
			if ips, e := net.LookupHost(host); e == nil && len(ips) > 0 {
				address = net.JoinHostPort(ips[0], port)
			}
		case "name-v4":
			network = "tcp4"
		}
	}
	var c net.Conn
	var err error
	if x.s.fault == "race-families" && net.ParseIP(host) == nil {
		c, err = dialRace(d, address)
	} else if limit > 0 && net.ParseIP(host) == nil && (x.s.variant == "dial-first" || x.s.fault == "two-second-floor") {
		c, err = x.dialSerial(host, port, started.Add(limit))
	} else {
		c, err = d.Dial(network, address)
	}
	select {
	case <-x.halt:
		if err == nil {
			_ = c.Close()
		}
		return nil, x.lateCause()
	default:
	}
	if err != nil {
		var dns *net.DNSError
		var t net.Error
		switch {
		case errors.As(err, &dns) && dns.Timeout():
			if x.s.fault == "dns-slow-tcp" {
				return nil, "connection_timeout"
			}
			return nil, "dns_timeout"
		case errors.As(err, &dns):
			if x.s.fault == "dns-as-tcp" {
				return nil, "connection_refused"
			}
			return nil, "dns_error"
		case errors.As(err, &t) && t.Timeout():
			return nil, "connection_timeout"
		case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET): // the second right after the handshake
			return nil, "connection_refused"
		}
		if x.s.fault == "route-as-tcp" {
			return nil, "connection_refused"
		}
		return nil, "destination_ip_unroutable"
	}
	raw := c.(*net.TCPConn)
	link := x.s.urgent(raw)
	p := &peer{raw: raw, conn: link}
	if conf != nil {
		below := &eofConn{Conn: link}
		tc := tls.Client(below, conf)
		if limit > 0 || x.s.fault == "zero-dial" {
			_ = raw.SetDeadline(started.Add(limit))
		}
		shaken := make(chan struct{})
		go func() {
			select {
			case <-x.halt:
				_ = raw.SetDeadline(time.Now())
			case <-shaken:
			}
		}()
		err := tc.Handshake()
		close(shaken)
		select {
		case <-x.halt:
			_ = raw.Close()
			return nil, x.lateCause()
		default:
		}
		if err != nil {
			_ = raw.Close()
			var t net.Error
			switch {
			case errors.As(err, &t) && t.Timeout():
				return nil, "connection_timeout"
			}
			if x.s.variant == "tls-choices" {
				switch {
				case errors.Is(err, io.EOF) && !below.eof.Load():
					return nil, "tls_alert_received"
				case strings.Contains(err.Error(), "failed to parse certificate"):
					return nil, "tls_certificate_error"
				}
			}
			return nil, x.tlsError(err, true)
		}
		_ = raw.SetDeadline(time.Time{})
		if x.s.fault == "tls-wakes" {
			below.woke = func() {
				x.mu.Lock()
				x.last = time.Now()
				x.mu.Unlock()
			}
		}
		p.conn, p.below = tc, below
	}
	p.r = p.conn
	return p, ""
}

// lateCause names what S has ended, or nothing if it was the client.
func (x *exchange) lateCause() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.late {
		return ""
	}
	return x.stage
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
		case <-x.halt:
			if s.fault != "keep-far" || x.lateCause() != "" {
				_ = far.raw.SetReadDeadline(time.Now())
				far.raw.Close()
			}
		case <-quit:
		}
	}()
	x.enter("http_response_timeout")
	if s.variant == "host-upper" {
		i := strings.LastIndexByte(asked, ':')
		asked = strings.ToUpper(asked[:i]) + ":0" + asked[i+1:]
	}
	token := base64.StdEncoding.EncodeToString(x.had.token)
	if number > 1 {
		asked, token = x.wrongAgain(asked, token)
	}
	req := "CONNECT " + asked + " HTTP/1.1\r\nHost: " + asked + "\r\n"
	if s.fault != "bare" {
		req += "Proxy-Authorization: Negotiate " + token + "\r\n"
	}
	req += "\r\n"
	if s.fault == "early-bytes" {
		time.Sleep(time.Millisecond)
		x.mu.Lock()
		req += string(x.client.held)
		x.client.held = nil
		x.mu.Unlock()
	}
	if _, err := io.WriteString(far.conn, req); err != nil {
		x.lost(far, err)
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
				x.lost(far, err)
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
		badLength := len(cl) > 1 || len(cl) == 1 && strings.Trim(cl[0], "0123456789") != "" || len(cl) == 1 && cl[0] == ""
		if s.fault == "loose-length" {
			badLength = len(cl) > 1
		}
		switch {
		case status < 100 || status > 599 || status == 101,
			parts[0] == "HTTP/1.0" && len(te) > 0, !fieldLines(head),
			status/100 != 2 && badLength:
			x.refuseFor("http_protocol_error")
			return false
		case status < 200:
			continue
		case status/100 == 2:
			if s.stopped() && s.fault == "stop-drop" {
				x.refuse(503, "connection_terminated", "")
				return false
			}
			if s.fault == "no-commit" {
				// Long enough to see the abort on a busy machine.
				for end := time.Now().Add(time.Second); !aborted(far.raw) && time.Now().Before(end); {
					time.Sleep(10 * time.Millisecond)
				}
				if aborted(far.raw) {
					x.refuseFor("connection_terminated")
					return false
				}
			}
			if !x.settle() {
				x.refuseFor("")
				return false
			}
			_ = far.conn.SetReadDeadline(time.Time{})
			// What came behind the header section is payload already.
			rest, _ := br.Peek(br.Buffered())
			far.r = io.MultiReader(bytes.NewReader(slices.Clone(rest)), far.conn)
			settled() // from here on an abort starts a final drain
			x.tunnel(far, s.agreement("HTTP/1.1 "+strings.Join(parts[1:], " "), head, fields))
			return false
		case status == 407 && (number == 1 || number == 2 && s.fault == "third-connect"):
			return true
		case status == 407:
			x.settle()
			x.refuse(502, "proxy_internal_error", "; received-status=407")
			return false
		}
		if !x.settle() {
			x.refuseFor("")
			return false
		}
		x.pass(far, br, line, fields, false)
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
	if late := x.lateCause(); late != "" {
		cause, status = late, 504
		if x.s.fault == "setup-407" && x.had.token != nil {
			x.refuse(502, "proxy_internal_error", "; received-status=407")
			return
		}
	}
	if strings.HasSuffix(cause, "timeout") {
		status = 504
	}
	x.settle()
	extra := ""
	if cause == "tls_alert_received" && x.s.variant == "tls-details" {
		extra = `; alert-message="TLS alert"`
	}
	x.refuse(status, cause, extra)
}

// refuse answers with an error of the proxy's own.
func (x *exchange) refuse(status int, cause, extra string) {
	x.refuseWith(status, cause, extra, "", "")
}

func (x *exchange) refuseWith(status int, cause, extra, field, why string) {
	if x.s.fault == "challenge-client" && (cause == "proxy_internal_error" || cause == "proxy_configuration_error") {
		field += "Proxy-Authenticate: Negotiate\r\n"
	}
	if cause == "proxy_internal_error" && extra == "; received-status=407" {
		why = "challenge"
	}
	body := say(cause, why)
	if cause != "" {
		extra = "; error=" + cause + extra
	}
	length := len(body)
	switch x.s.fault {
	case "long-length":
		length += 7
	case "last-member":
		extra += ", spnego-proxy; error=destination_unavailable"
	}
	keep := x.canReuse && status >= 500 && !x.s.stopped() && x.s.fault != "close-error"
	if !keep {
		field += "Connection: close\r\n"
	}
	msg := fmt.Sprintf("HTTP/1.1 %d Refused\r\nProxy-Status: spnego-proxy%s\r\n%sContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", status, extra, field, length, body)
	_ = x.client.raw.SetWriteDeadline(time.Now().Add(limitF))
	if _, err := io.WriteString(x.client.conn, x.withPendingGET(msg)); err != nil {
		x.client.reset()
		return
	}
	if keep {
		_ = x.client.raw.SetWriteDeadline(time.Time{})
		x.reusedAfterError = true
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

// pass sends the upstream's answer on, in the framing that it has. It returns
// true if the client's connection stays open, which keep asks for.
func (x *exchange) pass(far *peer, br *bufio.Reader, line string, fields map[string][]string, keep bool) bool {
	var b strings.Builder
	b.WriteString(x.withPendingGET(line) + "\r\n")
	keep = keep && (len(fields["transfer-encoding"]) > 0 || len(fields["content-length"]) == 1)
	if !keep {
		b.WriteString("Connection: close\r\n")
	}
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		if strings.HasPrefix(k, "x-") {
			b.WriteString(k + ": " + strings.Join(fields[k], ", ") + "\r\n")
		}
	}
	status := fields["proxy-status"]
	if slices.ContainsFunc(fields["connection"], func(v string) bool { return strings.Contains(strings.ToLower(v), "proxy-status") }) && x.s.fault != "keep-hop" ||
		x.s.fault == "drop-members" {
		status = nil
	}
	if x.s.fault != "mute" {
		status = append(slices.Clone(status), "spnego-proxy; received-status="+strings.Fields(line)[1])
	}
	if len(status) > 0 {
		b.WriteString("Proxy-Status: " + strings.Join(status, ", ") + "\r\n")
	}
	if x.s.fault == "empty-body" && !keep {
		_, _ = io.WriteString(x.client.conn, b.String()+"Content-Length: 0\r\n\r\n")
		x.drainClient()
		return false
	}
	left := int64(-1)
	chunked := len(fields["transfer-encoding"]) > 0
	if chunked {
		b.WriteString("Transfer-Encoding: chunked\r\n")
	} else if v := fields["content-length"]; len(v) == 1 {
		left, _ = strconv.ParseInt(v[0], 10, 64)
		fmt.Fprintf(&b, "Content-Length: %d\r\n", left)
	}
	b.WriteString("\r\n")
	if x.noBody {
		left, chunked = 0, false
	}
	first := time.Now()
	send := func(p []byte) bool {
		end := time.Now().Add(limitF)
		switch x.s.fault {
		case "refusal-stale":
			end = first.Add(limitF)
		case "refusal-wait":
			end = time.Time{}
		}
		_ = x.client.raw.SetWriteDeadline(end)
		_, err := x.client.conn.Write(p)
		return err == nil
	}
	if !send([]byte(b.String())) {
		x.client.reset()
		return false
	}
	whole := false
	x.s.cuts.Store(x.client.raw, true)
	defer x.s.cuts.Delete(x.client.raw)
	switch {
	case chunked:
		whole = passChunks(br, send)
	default:
		const tail = 256 << 10
		buffer := keep && left > tail && x.s.variant == "buffer-get"
		if buffer {
			// Leave most of the queue in the proxy, not in TCP.
			_ = x.client.raw.SetWriteBuffer(64 << 10)
		}
		buf := make([]byte, 16<<10)
		for left != 0 {
			if buffer && left <= tail {
				x.mu.Lock()
				pipeline := bytes.HasPrefix(x.client.held, []byte("CONNECT ")) && bytes.Contains(x.client.held, []byte("\r\n\r\n"))
				x.mu.Unlock()
				if pipeline {
					rest := make([]byte, left)
					if _, err := io.ReadFull(br, rest); err == nil {
						x.pendingGET = string(rest)
						left = 0
					}
					break
				}
				buffer = false
			}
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
	if keep && whole && strings.HasPrefix(line, "HTTP/1.1 200 ") && persists(line, fields) && br.Buffered() == 0 {
		x.idlePlain = far
	} else {
		far.close()
	}
	if !whole && x.s.fault != "cut-fin" {
		x.client.reset()
		return false
	}
	x.s.cuts.Delete(x.client.raw)
	if keep {
		return true
	}
	x.drainClient()
	return false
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

// withPendingGET keeps response order for a pipelined CONNECT, including
// a local error or an upstream refusal. The GET does not count as payload.
func (x *exchange) withPendingGET(answer string) string {
	if x.pendingGET == "" {
		return answer
	}
	answer = x.pendingGET + answer
	x.pendingGET = ""
	return answer
}

// tunnel relays both directions until a rule ends it.
func (x *exchange) tunnel(far *peer, head string) {
	head = x.withPendingGET(head)
	if x.s.fault == "extra-up" {
		_, _ = far.conn.Write([]byte("!"))
	}
	x.mu.Lock()
	if x.client.gone {
		far.close()
		x.mu.Unlock()
		return
	}
	x.far, x.open, x.last, x.head = far, true, time.Now(), true
	x.wrote = [2]time.Time{x.last, x.last}
	x.got[0] = int64(len(x.client.held))
	x.logged = make(chan struct{})
	x.s.tunnels.Store(x, true)
	x.mu.Unlock()
	go x.read(far)
	var wg sync.WaitGroup
	wg.Go(func() { x.write(x.client, far, "") })
	wg.Go(func() { x.write(far, x.client, head) })
	x.watch()
	wg.Wait()
	if d, ok := map[string]time.Duration{"late-log": 1700 * time.Millisecond, "later-log": 16 * time.Second}[x.s.variant]; ok {
		select {
		case <-x.s.dead:
		case <-time.After(d):
		}
	}
	x.report()
	close(x.logged)
	x.s.tunnels.Delete(x)
}

// report writes the line about a tunnel that is over.
func (x *exchange) report() {
	x.mu.Lock()
	defer x.mu.Unlock()
	reason, n := x.reason, x.passed
	switch x.s.fault {
	case "no-log":
		return
	case "wrong-reason":
		reason = "completed"
	case "count-held":
		n = x.got
	}
	args := []any{"client_addr", x.client.raw.RemoteAddr().String(), "target", x.target}
	if x.s.noproxy != "*" {
		args = append(args, "upstream_addr", x.s.proxy)
	}
	args = append(args, "reason", reason, "bytes_up", n[0], "bytes_down", n[1])
	if name, raw := x.leak(); name != "" {
		args = append(args, name, json.RawMessage(raw))
	}
	x.s.log.Info("tunnel closed", args...)
	if x.s.fault == "log-twice" {
		x.s.log.Info("tunnel closed", args...)
	}
}

// write passes on what one side sent to the other.
func (x *exchange) write(from, to *peer, first string) {
	dir := x.index(from)
	// On TLS 1.2 keep the last reply byte for the fault. Otherwise both
	// writers can empty their queues before either reader sees EOF.
	saveLast := x.s.fault == "end-early" && from.tls12()
	holdEnd := to.tls12() && x.s.fault != "tls12-pass-end" ||
		to.below != nil && !to.tls12() && x.s.fault == "tls13-hold-end"
	var buf []byte // one for all pieces, or a busy proxy would mostly collect garbage
	for !x.s.over() {
		x.mu.Lock()
		// TLS 1.2 would turn the client's end into the end of the answer, so that
		// end stays here.
		for first == "" && !to.closed && !x.done() && x.reason == "" {
			wait := len(from.held) == 0 && (!from.ended || holdEnd)
			if !wait && !(saveLast && len(from.held) == 1 && !from.ended) {
				break
			}
			x.cond.Wait()
		}
		if to.closed || x.done() {
			x.mu.Unlock()
			return
		}
		if first == "" && len(from.held) == 0 || from.ended && x.s.fault == "end-early" && first == "" {
			if x.reason == "" {
				to.endWrite() // everything is passed on
				if to.finished && to == x.client && from.tls12() || x.client.finished && x.far.finished {
					x.end("completed")
				}
			}
			x.cond.Broadcast()
			x.mu.Unlock()
			return
		}
		if first != "" && x.s.fault == "head-abort" && from.gone {
			to.reset()
			x.mu.Unlock()
			return
		}
		chunk := []byte(first[:min(len(first), 64<<10)])
		if first == "" {
			n := len(from.held)
			if saveLast && n > 1 {
				n--
			}
			buf = append(buf[:0], from.held[:n]...)
			chunk = buf
		}
		x.busy[dir] = true
		x.mu.Unlock()
		if first == "" && (x.s.fault == "echo-up" && from == x.far || x.s.fault == "echo-down" && from == x.client) {
			_, _ = from.conn.Write(chunk)
		}
		n, err := x.push(to, chunk)
		x.mu.Lock()
		x.busy[dir] = false
		if n > 0 {
			if x.s.fault == "busy-clocks" {
				x.s.moved.Store(time.Now().UnixNano())
			}
			if first != "" {
				first = first[n:]
				x.head = first != ""
				if x.s.fault == "head-idle" {
					x.last = time.Now()
				}
			} else {
				x.passed[dir] += int64(n)
				if x.sample == nil {
					x.sample = slices.Clone(chunk[:min(n, 32)])
				}
				from.held = append(from.held[:0], from.held[min(n, len(from.held)):]...)
				if x.s.fault != "idle-up-only" || from == x.client {
					x.last = time.Now()
				}
			}
			if x.s.fault != "head-stale" || !x.head {
				x.wrote[dir] = time.Now()
			}
		}
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) && !to.closed {
			x.abort(to)
		}
		x.cond.Broadcast()
		x.mu.Unlock()
		x.stall(dir)
	}
}

// done reports whether nothing more may be passed on. The lock is held.
func (x *exchange) done() bool { return x.timed() && x.s.fault != "late-room" }

// timed reports whether T or D has ended the tunnel. The lock is held.
func (x *exchange) timed() bool {
	return x.reason == "idle_timeout" || x.reason == "write_timeout" || x.reason == "shutdown"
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
			over := to.closed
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

// watch looks at the clocks and at the ends, and closes each connection when a
// rule says so.
func (x *exchange) watch() {
	s, c, f := x.s, x.client, x.far
	full := func(p *peer) bool { return len(p.held) >= limitB }
	patience := s.idle
	s.watched.Add(1)
	defer s.watched.Add(-1)
	if s.fault == "early-write-cut" || s.fault == "rash-write-cut" {
		patience /= 4
	}
	for {
		// With hundreds of tunnels the looks alone would keep a CPU busy.
		time.Sleep(max(2*time.Millisecond, time.Duration(s.watched.Load())*100*time.Microsecond))
		x.mu.Lock()
		now := time.Now()
		for _, p := range []*peer{c, f} {
			// While the buffer has room, the reader sees the abort, after the last bytes.
			if !p.closed && (full(p) || p.ended) && s.fault != "miss-abort" && aborted(p.raw) {
				x.abort(p)
			}
		}
		if s.fault == "first-fin" && (c.ended || f.ended) {
			x.end("completed")
		}
		if x.reason == "" && s.idle > 0 && !s.overlooksClocks() {
			switch {
			case (len(c.held) > 0 && now.Sub(x.wrote[0]) >= patience) || (len(f.held) > 0 || x.head && s.fault != "head-no-clock") && now.Sub(x.wrote[1]) >= patience:
				x.end("write_timeout")
			case now.Sub(x.last) >= s.idle:
				x.end("idle_timeout")
			}
		}
		switch x.reason {
		case "":
		case "completed":
			// Only the end of a TLS 1.2 upstream leaves the client's to wait for.
			c.held = nil
			if !f.closed || !f.tls12() || c.ended || now.Sub(x.cut) >= limitF {
				c.close()
				f.close()
			}
		default:
			for i, p := range []*peer{f, c} { // i is the direction towards p
				from := x.client
				if p == c {
					from = f
				}
				if x.done() || !from.gone && s.fault != "late-room" {
					from.held = nil // found no room, or comes from the side that lives
				}
				waits := len(from.held) > 0 || x.busy[i] || p == c && x.head && !x.timed()
				blind := s.variant == "no-ack" || s.variant == "no-ack-far" && p == f || s.fault == "early-write-cut" && x.reason == "write_timeout"
				rash := s.fault == "rash-reset" || s.fault == "rash-write-cut" && x.reason == "write_timeout"
				if !p.closed && (!waits && !blind && (p.unsent() == 0 || rash) || now.Sub(x.cut) >= limitF && s.fault != "no-cut-limit") {
					if s.fault == "cut-end" || s.fault == "abort-fin-direct" && s.noproxy == "*" && strings.HasSuffix(x.reason, "_aborted") {
						p.endWrite()
						p.close()
					}
					p.reset()
				}
			}
		}
		over := c.closed && f.closed
		if c.closed {
			x.free() // the far side's connection takes no place
		}
		x.cond.Broadcast()
		x.mu.Unlock()
		if over {
			return
		}
	}
}
