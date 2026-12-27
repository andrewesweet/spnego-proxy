package trace

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// Limits of the breaker rules. C comes by flag, L and W are proposals of the
// rules and have no flag.
const (
	LimitCB = 2 * time.Second
	LimitL  = 30 * time.Second
	LimitW  = 60 * time.Second
)

// maxClients is the number of requests in one scenario.
const maxClients = 6

// Kinds of events of the area breaker. Num is the request or the KDC exchange.
const (
	EvArrive = "arrive"
	EvLeave  = "leave"
	EvFile   = "file"   // the password file now holds Text
	EvPolicy = "policy" // how the KDC treats a kind of message from now on
	EvSaid   = "answer" // the KDC's answer Text is handed to the proxy
	EvRead   = "read"   // the proxy has read the answer
	EvLost   = "lost"   // the lab keeps the answer Text back, or closes without one

	EvAsked = "asked" // a message of the proxy reaches the KDC, Text is its kind and value
	EvToken = "token" // a request reaches the upstream proxy, Text is its authenticator
)

// GenerateBreaker writes one scenario of the area breaker.
func GenerateBreaker(seed uint64, index int, _ Focus) *Scenario {
	g := &generator{Rand: rand.New(rand.NewPCG(seed, uint64(index)|1<<40))}
	s := &Scenario{Seed: seed, Index: index, Mode: "breaker", Link: "plain", Far: "accept", Request: "good"}
	g.s = s
	s.Threshold = 1 + g.IntN(3)
	s.First = []string{"wrong", "wrong", "wrong", "right", "right", "right", "right", "empty"}[g.IntN(8)]
	if g.chance(40) {
		g.kdc()
	}
	left := maxClients
	for round := range 3 + g.IntN(3) {
		if left == 0 {
			break
		}
		if round > 0 {
			if g.chance(30) {
				g.kdc()
			}
			if g.chance(30) {
				g.file("decided")
			}
		}
		n := 1
		if g.chance(35) {
			n = min(left, 2+g.IntN(3))
		}
		left -= n
		// A test can tell the state of the breaker only from 1 s after it
		// opened to 0.1 s before C, and from 1 s after C on.
		var gap time.Duration
		switch p := g.IntN(100); {
		case round == 0:
		case p < 35:
			gap = time.Duration(g.IntN(20000)) * time.Microsecond
		case p < 70:
			gap = time.Second + time.Duration(50+g.IntN(750))*time.Millisecond
		case p < 80:
			gap = LimitCB + time.Duration(g.IntN(60)-10)*time.Millisecond
		default:
			gap = LimitCB + time.Second + time.Duration(50+g.IntN(200))*time.Millisecond
		}
		g.add(Step{Who: "client", Op: "arrive", N: n, Wait: "decided", Gap: gap})
		if g.chance(30) { // something happens while the KDC still thinks
			at := []string{"as", "proof", "proof", "tgs"}[g.IntN(4)]
			slow := Step{Who: "kdc", Op: at, Arg: "ok", N: 100 + g.IntN(300)}
			for _, st := range s.Steps {
				if st.Who == "kdc" && st.Op == at {
					slow.Arg = st.Arg
				}
			}
			if round > 0 {
				slow.Wait = "decided"
			}
			s.Steps = append(s.Steps[:len(s.Steps)-1], slow, s.Steps[len(s.Steps)-1])
			switch p := g.IntN(100); {
			case p < 40:
				g.file(at)
			case p < 80 || left == 0:
				g.add(Step{Who: "client", Op: "leave", Wait: at, Gap: g.gap() / 2})
			default:
				g.add(Step{Who: "client", Op: "arrive", N: 1, Wait: at, Gap: g.gap() / 2})
				left--
			}
		}
	}
	return s
}

func (g *generator) kdc() {
	kind := []string{"as", "proof", "proof", "tgs", "tgs"}[g.IntN(5)]
	what := []string{"ok", "ok", "close", "lose"}
	switch kind {
	case "as":
		what = append(what, "18", "37", "60")
	case "proof":
		what = append(what, "24", "18", "37", "23")
	case "tgs":
		what = append(what, "7", "20", "31", "32", "44", "60")
	}
	st := Step{Who: "kdc", Op: kind, Arg: what[g.IntN(len(what))]}
	if g.chance(4) {
		st.Arg = "silent"
	}
	if g.chance(30) {
		st.N = 1 + g.IntN(300)
	}
	if len(g.s.Steps) > 0 {
		st.Wait = "decided"
	}
	g.add(st)
}

func (g *generator) file(wait string) {
	arg := []string{"right", "right", "wrong", "wrong", "empty", "gone"}[g.IntN(6)]
	g.add(Step{Who: "file", Op: "write", Arg: arg, Wait: wait, Gap: g.gap() / 2})
	if (arg == "empty" || arg == "gone") && g.chance(70) {
		// An editor that empties the file and writes it again.
		g.add(Step{Who: "file", Op: "write", Arg: []string{"right", "wrong"}[g.IntN(2)], Gap: g.gap()})
	}
}

// longLife ends a scenario whose attempts have used up the time of a normal run.
const longLife = 15 * time.Second

// BreakerRig is what the scenarios of the area breaker share.
type BreakerRig struct {
	opt    Options
	kdc    *env.KDC
	real   string // address of the KDC
	conf   string
	dir    string
	wrong  string
	keys   map[string][]byte // of the passwords, by name
	secret []byte            // of the service
	stalls *stalls
}

var kdcAddress = regexp.MustCompile(`(?m)^ +kdc = (\S+)$`)

// NewBreakerRig starts the KDC.
func NewBreakerRig(ctx context.Context, opt Options) (*BreakerRig, error) {
	kdc, err := env.StartKDC(ctx)
	if err != nil {
		return nil, fmt.Errorf("start the KDC: %w", err)
	}
	r := &BreakerRig{opt: opt, kdc: kdc, wrong: "battery-staple-2", keys: map[string][]byte{}, stalls: watchStalls()}
	conf, err := os.ReadFile(kdc.Krb5Conf)
	if err != nil {
		return nil, err
	}
	m := kdcAddress.FindStringSubmatch(string(conf))
	if m == nil {
		return nil, errors.New("no address of the KDC in " + kdc.Krb5Conf)
	}
	r.conf, r.real = string(conf), m[1]
	for name, password := range map[string]string{"right": kdc.Password, "wrong": r.wrong, "empty": ""} {
		if r.keys[name], err = passwordKey(password, kdc.Realm+kdc.User); err != nil {
			return nil, err
		}
	}
	if r.secret, err = serviceKey(kdc.Keytab); err != nil {
		return nil, err
	}
	if r.dir, err = os.MkdirTemp("", "lab-breaker-"); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *BreakerRig) Close() {
	close(r.stalls.stop)
	_ = r.kdc.Stop()
	_ = os.RemoveAll(r.dir)
}

// Run plays the scenarios, each with a proxy process of its own.
func (r *BreakerRig) Run(ctx context.Context, scenarios []*Scenario) ([]*Record, error) {
	records := make([]*Record, len(scenarios))
	slots := make(chan struct{}, r.opt.Jobs)
	starts := make(chan struct{}, 3)
	var wg sync.WaitGroup
	for i, s := range scenarios {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			records[i] = r.run(ctx, s, starts)
		})
	}
	wg.Wait()
	return records, ctx.Err()
}

// life is one proxy process with its KDC, upstream proxy and clients.
type life struct {
	rig    *BreakerRig
	rec    *Record
	proxy  *env.Proxy
	passwd string // path of the password file
	kdcEnd string // address that the proxy knows as its KDC
	done   chan struct{}

	mu        sync.Mutex
	policy    map[string]Step
	exchanges int64
	open      map[string]int  // messages that the KDC has not answered, by kind
	lossy     map[string]bool // kinds of messages of which one got no answer
	clients   []*client
}

type client struct {
	id      int64
	conn    *net.TCPConn
	decided bool // it has an answer, or has left
}

func (r *BreakerRig) run(ctx context.Context, s *Scenario, starts chan struct{}) *Record {
	rec := newRecord(s, 0)
	l := &life{rig: r, rec: rec, done: make(chan struct{}), policy: map[string]Step{}, open: map[string]int{}, lossy: map[string]bool{}}
	void := func(err error) *Record {
		rec.Void = err.Error()
		return rec
	}
	dir, err := os.MkdirTemp(r.dir, "life-")
	if err != nil {
		return void(err)
	}
	k := &env.KDC{Dir: dir, Realm: r.kdc.Realm, User: r.kdc.User, SPN: r.kdc.SPN, Keytab: r.kdc.Keytab,
		PasswordFile: filepath.Join(dir, "password.txt"), Krb5Conf: filepath.Join(dir, "krb5.conf")}
	l.passwd = k.PasswordFile
	if err := l.write(s.First); err != nil {
		return void(err)
	}
	kdc, datagrams, err := listenBoth()
	if err != nil {
		return void(err)
	}
	defer kdc.Close()
	l.kdcEnd = kdc.Addr().String()
	defer datagrams.Close()
	defer close(l.done)
	go l.serveStreams(kdc)
	go l.serveDatagrams(datagrams)
	if err := os.WriteFile(k.Krb5Conf, []byte(strings.ReplaceAll(r.conf, r.real, l.kdcEnd)), 0o600); err != nil {
		return void(err)
	}
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return void(err)
	}
	defer upstream.Close()
	go func() { _ = http.Serve(upstream, http.HandlerFunc(l.upstream)) }()

	args := append([]string{"-cb-threshold", strconv.Itoa(s.Threshold), "-cb-timeout", LimitCB.String()}, r.opt.Args...)
	pctx := ctx
	if len(r.opt.Env) > 0 {
		pctx = env.WithEnv(ctx, r.opt.Env)
	}
	starts <- struct{}{}
	l.proxy, err = env.StartProxy(pctx, r.opt.Bin, k, upstream.Addr().String(), env.Limits{Workers: 2}, args...)
	<-starts
	if err != nil {
		return void(err)
	}
	defer l.proxy.Stop()
	began := time.Now()

	for i, st := range s.Steps {
		if time.Since(began) > longLife {
			rec.add(Event{Conn: "-", Kind: EvNote, Text: fmt.Sprintf("the steps from %d on are left out, the scenario lasts too long", i+1)})
			break
		}
		if st.Wait != "" && !l.await(ctx, st.Wait) {
			rec.add(Event{Conn: "-", Kind: EvNote, Text: fmt.Sprintf("step %d: %q did not come true", i+1, st.Wait)})
			continue
		}
		pause(st.Gap)
		if err := l.step(st); err != nil {
			return void(err)
		}
	}
	l.await(ctx, "decided")
	time.Sleep(150 * time.Millisecond) // for a message that nobody asked for
	rec.Stall = r.stalls.worst(began, time.Now())
	rec.add(Event{Conn: "-", Kind: EvDone})
	return rec
}

// listenBoth finds a port that is free for TCP and for UDP.
func listenBoth() (stream net.Listener, datagrams net.PacketConn, err error) {
	for range 10 {
		if stream, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return nil, nil, err
		}
		if datagrams, err = net.ListenPacket("udp", stream.Addr().String()); err == nil {
			return stream, datagrams, nil
		}
		_ = stream.Close()
	}
	return nil, nil, err
}

func (l *life) step(st Step) error {
	switch st.Who {
	case "client":
		if st.Op == "leave" {
			l.leave()
			return nil
		}
		for range max(st.N, 1) {
			if err := l.arrive(); err != nil {
				return err
			}
		}
	case "file":
		l.rec.add(Event{Conn: "p", Kind: EvFile, Text: st.Arg})
		return l.write(st.Arg)
	case "kdc":
		l.mu.Lock()
		l.policy[st.Op] = st
		delete(l.lossy, st.Op)
		l.mu.Unlock()
		l.rec.add(Event{Conn: "k", Kind: EvPolicy, Num: int64(st.N), Text: st.Op + " " + st.Arg})
	}
	return nil
}

// write replaces the password file in one step.
func (l *life) write(what string) error {
	text := map[string]string{"right": l.rig.kdc.Password, "wrong": l.rig.wrong}[what]
	if what == "gone" {
		if err := os.Remove(l.passwd); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil // it was gone already
	}
	if err := os.WriteFile(l.passwd+".new", []byte(text+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(l.passwd+".new", l.passwd)
}

// await waits for a state: every client that stays is served, or the KDC has a
// message of this kind and has not answered it.
func (l *life) await(ctx context.Context, cond string) bool {
	limit := time.Second
	if cond == "decided" {
		limit = LimitW + 2*time.Second
	}
	for deadline := time.Now().Add(limit); ctx.Err() == nil; time.Sleep(200 * time.Microsecond) {
		l.mu.Lock()
		ok := l.open[cond] > 0
		if cond == "decided" {
			ok = true
			for _, c := range l.clients {
				ok = ok && c.decided
			}
		}
		l.mu.Unlock()
		if ok {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
	return false
}

// arrive sends one request and reads its answer in the background.
func (l *life) arrive() error {
	conn, err := net.DialTimeout("tcp", l.proxy.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	l.mu.Lock()
	c := &client{id: int64(len(l.clients) + 1), conn: conn.(*net.TCPConn)}
	l.clients = append(l.clients, c)
	l.mu.Unlock()
	name := fmt.Sprintf("c%d", c.id)
	target := fmt.Sprintf("x%d.test", c.id)
	text := fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", target, target)
	if c.id%2 == 0 {
		text = fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, target)
	}
	l.rec.add(Event{Conn: name, Kind: EvArrive, Num: c.id})
	if _, err := conn.Write([]byte(text)); err != nil {
		return err
	}
	go func() {
		defer conn.Close()
		var got []byte
		buf := make([]byte, 16<<10)
		_ = conn.SetReadDeadline(time.Now().Add(LimitW + 5*time.Second))
		first := time.Duration(0)
		for !complete(got) {
			n, err := conn.Read(buf)
			if n > 0 && len(got) == 0 {
				first = l.rec.now()
			}
			got = append(got, buf[:n]...)
			if err != nil {
				break
			}
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if c.decided {
			return // it has left
		}
		c.decided = true
		l.mend()
		if len(got) > 0 {
			l.rec.add(Event{Conn: name, Kind: EvHead, Num: int64(parseHead(string(got)).status), Text: string(got), T0: first})
		} else {
			l.rec.add(Event{Conn: name, Kind: EvReset, Num: c.id, Text: "no answer"})
		}
	}()
	return nil
}

// complete reports whether b holds a whole answer. The lab's own have no content.
func complete(b []byte) bool {
	head, body, ok := strings.Cut(string(b), "\r\n\r\n")
	if !ok {
		return false
	}
	h := parseHead(head + "\r\n\r\n")
	n, err := strconv.Atoi(h.fields.Get("Content-Length"))
	return h.fields.Get("X-Lab") != "" || err == nil && len(body) >= n
}

// mend ends a loss of messages once an attempt has suffered from it. Otherwise
// each attempt of a patient proxy would last up to L. Needs mu.
func (l *life) mend() {
	for kind := range l.lossy {
		st := l.policy[kind]
		st.Arg = "ok"
		l.policy[kind] = st
		l.rec.add(Event{Conn: "k", Kind: EvPolicy, Num: int64(st.N), Text: kind + " ok"})
	}
	clear(l.lossy)
}

// leave lets the first client that still waits go away.
func (l *life) leave() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.clients {
		if !c.decided {
			c.decided = true
			l.rec.add(Event{Conn: fmt.Sprintf("c%d", c.id), Kind: EvLeave, Num: c.id})
			_ = c.conn.SetLinger(0)
			_ = c.conn.Close()
			return
		}
	}
}

// upstream is the upstream proxy. It refuses each CONNECT, so no tunnel stays.
func (l *life) upstream(w http.ResponseWriter, req *http.Request) {
	id, _ := strconv.ParseInt(strings.TrimPrefix(strings.Split(req.Host, ".")[0], "x"), 10, 64)
	text, err := authenticator(l.rig.secret, req.Header.Get("Proxy-Authorization"))
	if err != nil {
		l.rec.add(Event{Conn: "u", Kind: EvBad, Num: id, Text: "a request without a good token: " + err.Error()})
	} else {
		l.rec.add(Event{Conn: "u", Kind: EvToken, Num: id, Text: text})
	}
	w.Header().Set("X-Lab", "1")
	w.Header().Set("Content-Length", "0")
	if req.Method == http.MethodConnect {
		w.WriteHeader(http.StatusForbidden)
	}
}

// The KDC, as the proxy sees it.

func (l *life) serveStreams(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for {
				msg, err := readFrame(c)
				if err != nil {
					return
				}
				x, reply, ok := l.exchange(msg)
				if !ok {
					return
				}
				if _, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(reply))), reply...)); err != nil {
					return
				}
				if !l.readBy(x, c) {
					return
				}
			}
		}()
	}
}

func (l *life) serveDatagrams(pc net.PacketConn) {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		msg := append([]byte(nil), buf[:n]...)
		go func() {
			if _, reply, ok := l.exchange(msg); ok {
				_, _ = pc.WriteTo(reply, from)
			}
		}()
	}
}

// readBy waits until the proxy has read the answer to exchange x, and says so
// in the record. It returns false if the connection is over. A socket that is
// closed with unread bytes answers with a reset.
func (l *life) readBy(x int64, c net.Conn) bool {
	k, err := kernel()
	for deadline := time.Now().Add(LimitL); err == nil && time.Now().Before(deadline); time.Sleep(100 * time.Microsecond) {
		s, err := k.ask(c.RemoteAddr().(*net.TCPAddr), c.LocalAddr().(*net.TCPAddr))
		if err != nil {
			return true
		}
		if s.found && s.state == 1 {
			if s.rx == 0 {
				l.rec.add(Event{Conn: "k", Kind: EvRead, Num: x})
				return true
			}
			continue
		}
		// It has closed its end. Then the next read tells how.
		var one [1]byte
		if _, err := c.Read(one[:]); errors.Is(err, io.EOF) {
			l.rec.add(Event{Conn: "k", Kind: EvRead, Num: x})
		}
		return false
	}
	return true
}

func readFrame(c net.Conn) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > 1<<20 {
		return nil, errors.New("a message of more than 1 MiB")
	}
	msg := make([]byte, n)
	_, err := io.ReadFull(c, msg)
	return msg, err
}

// exchange treats one message as the scenario says. ok is false if the proxy
// gets no answer.
func (l *life) exchange(msg []byte) (x int64, reply []byte, ok bool) {
	m := readKDCMessage(msg)
	kind, text := m.kind, m.kind
	if kind == "renew" {
		kind = "tgs"
	}
	if m.kind == "proof" {
		value := "unknown"
		for name, key := range l.rig.keys {
			if _, err := open(key, m.proof, usageTimestamp); err == nil {
				value = name
			}
		}
		text = fmt.Sprintf("proof %s %s", value, digest(string(m.proof)))
	}
	l.mu.Lock()
	l.exchanges++
	x = l.exchanges
	st := l.policy[kind]
	if slices.Contains([]string{"close", "lose", "silent"}, st.Arg) {
		l.lossy[kind] = true
	}
	l.rec.add(Event{Conn: "k", Kind: EvAsked, Num: x, Text: text, ID: m.id})
	l.open[kind]++
	l.mu.Unlock()
	answer := func(kindOfEvent, text string) {
		l.mu.Lock()
		l.open[kind]--
		l.rec.add(Event{Conn: "k", Kind: kindOfEvent, Num: x, Text: text})
		l.mu.Unlock()
	}
	wait := func(d time.Duration) {
		select {
		case <-l.done:
		case <-time.After(d):
		}
	}
	wait(time.Duration(st.N) * time.Millisecond)
	switch st.Arg {
	case "silent":
		wait(time.Hour)
		return x, nil, false
	case "close":
		answer(EvLost, "nothing")
		return x, nil, false
	case "", "ok", "lose":
		reply, err := l.forward(msg)
		if err != nil {
			answer(EvBad, "the KDC of the lab: "+err.Error())
			return x, nil, false
		}
		if st.Arg == "lose" {
			answer(EvLost, meaning(m, readKDCMessage(reply)))
			return x, nil, false
		}
		answer(EvSaid, meaning(m, readKDCMessage(reply)))
		return x, reply, true
	}
	code, _ := strconv.ParseInt(st.Arg, 10, 64)
	reply = kdcError(code, l.rig.kdc.Realm, markText)
	answer(EvSaid, meaning(m, readKDCMessage(reply)))
	return x, reply, true
}

// markText stands in the lab's own KDC errors. BREAKER-14 keeps it from clients.
const markText = "mark-of-the-kdc"

// meaning is the name that Breaker.tla has for an answer.
func meaning(asked, said kdcMessage) string {
	code := strconv.FormatInt(said.code, 10)
	switch asked.kind {
	case "as":
		if said.kind == "asrep" {
			return "grantAS"
		}
		if code == "25" {
			return code
		}
	case "proof":
		if said.kind == "asrep" {
			return "accept"
		}
		if code == "24" || code == "25" || code == "52" {
			return code
		}
	default:
		if said.kind == "tgsrep" {
			return map[string]string{"tgs": "service", "renew": "renewed"}[asked.kind]
		}
		if code == "20" || code == "31" || code == "32" || code == "44" {
			return code
		}
		if asked.kind == "renew" {
			return "decline"
		}
	}
	return "error"
}

func (l *life) forward(msg []byte) ([]byte, error) {
	c, err := net.DialTimeout("tcp", l.rig.real, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(msg))), msg...)); err != nil {
		return nil, err
	}
	return readFrame(c)
}
