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
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
	"github.com/andrewesweet/spnego-proxy/lab/internal/krb"
)

// Limits of the breaker rules. C and Z come by flag, L has none.
const (
	LimitCB = 2 * time.Second
	LimitL  = 30 * time.Second
	LimitZ  = 5 * time.Second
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

	EvNet   = "net"   // from now on no KDC can be reached ("down"), or it can again ("up")
	EvAsked = "asked" // a message of the proxy reaches the KDC, Text is its kind and value
	EvToken = "token" // a request reaches the upstream proxy, Text is its authenticator
	EvDeny  = "deny"  // the upstream proxy answers it with a 407
)

// GenerateBreaker writes one scenario of the area breaker.
func GenerateBreaker(seed uint64, index int, _ Focus) *Scenario {
	g := &generator{Rand: rand.New(rand.NewPCG(seed, uint64(index)|1<<40))}
	s := &Scenario{Seed: seed, Index: index, Mode: "breaker", Link: "plain", Far: "accept", Request: "good"}
	g.s = s
	if own := rand.New(rand.NewPCG(seed, uint64(index)|1<<41)); own.IntN(100) < 45 || index >= breakerDraws && index < breakerCount {
		g.Rand = own
		g.promisedLife()
		return s
	} else if own := rand.New(rand.NewPCG(seed, uint64(index)|1<<42)); own.IntN(100) < 12 {
		g.Rand = own
		g.silentLife()
		return s
	} else if own := rand.New(rand.NewPCG(seed, uint64(index)|1<<43)); own.IntN(100) < 10 {
		g.Rand = own
		g.unreachableLife()
		return s
	} else if own := rand.New(rand.NewPCG(seed, uint64(index)|1<<44)); own.IntN(100) < 8 {
		g.Rand = own
		g.loneLife()
		return s
	}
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

func (g *generator) between(from, to time.Duration) time.Duration {
	return from + time.Duration(g.Int64N(int64(to-from)))
}

// promisedLife writes a scenario for one of the promises that became rules:
// one attempt for a burst, the limit on proofs, the refresh, the second try
// after a 407, a missing password, and S while the KDC thinks.
func (g *generator) promisedLife() {
	const s = time.Second
	sc := g.s
	sc.First, sc.Threshold = "right", 1+g.IntN(3)
	arrive := func(n int, how, wait string, gap time.Duration) {
		g.add(Step{Who: "client", Op: "arrive", Arg: how, N: n, Wait: wait, Gap: gap})
	}
	kdc := func(kind, arg string, ms int) {
		st := Step{Who: "kdc", Op: kind, Arg: arg, N: ms}
		if len(sc.Steps) > 0 {
			st.Wait = "decided"
		}
		g.add(st)
	}
	deny := func(n int) {
		st := Step{Who: "upstream", Op: "deny", N: n}
		if len(sc.Steps) > 0 {
			st.Wait = "decided"
		}
		g.add(st)
	}
	any := func(words ...string) string { return words[g.IntN(len(words))] }
	how := func() string { return any("connect", "connect", "connect", "plain") }
	closed := func() time.Duration { return g.between(LimitCB+1050*time.Millisecond, LimitCB+1250*time.Millisecond) }
	switch p := g.IntN(100); {
	case sc.Index >= breakerDraws && sc.Index < breakerDraws+8:
		// One failed proof on either side of an edit. The third request
		// is barred by M alone, even though the password is now right.
		sc.Threshold, sc.First = 3, "wrong"
		sc.Tries = tries(sc.Threshold)
		arrive(1, how(), "", 0)
		g.add(Step{Who: "file", Op: "write", Arg: "right", Wait: "decided"})
		kdc("proof", any("18", "37", "23"), 0)
		arrive(1, how(), "decided", g.between(1050*time.Millisecond, 1300*time.Millisecond))
		kdc("proof", "ok", 0)
		arrive(1, how(), "decided", g.between(1050*time.Millisecond, 1300*time.Millisecond))
	case sc.Index >= breakerDraws+8 && sc.Index < breakerCount:
		// The second CONNECT needs the held ticket. Either this request
		// already made an attempt, or its refresh fails.
		if sc.Index%2 != 0 {
			arrive(1, how(), "", 0)
			kdc("tgs", any("close", "lose", "7"), 0)
		}
		deny(1)
		arrive(1, "connect", "decided", g.between(1050*time.Millisecond, 1300*time.Millisecond))
	case p < 18: // a burst meets a failing KDC
		sc.Threshold = 2 + g.IntN(2)
		// The burst must have come 1 s before the end, or it may start another attempt.
		long := 1050 + g.IntN(150)
		switch g.IntN(3) {
		case 0:
			kdc("as", any("18", "37", "60"), long)
		case 1:
			kdc("proof", any("18", "37", "23"), long)
		default:
			kdc("tgs", any("7", "60"), long)
		}
		arrive(2+g.IntN(3), "", "decided", 0)
		arrive(1, "", "decided", g.between(1050*time.Millisecond, 1500*time.Millisecond))
		for _, kind := range []string{"as", "proof", "tgs"} {
			kdc(kind, "ok", 0)
		}
		arrive(1, "", "decided", closed())
	case p < 40: // proofs that bring nothing
		sc.Threshold = 2 + g.IntN(2)
		sc.Tries = tries(sc.Threshold)
		refunds := g.chance(25)
		if refunds { // each proof is accepted, so none counts
			kdc("tgs", any("20", "32"), 0)
		}
		for i := range sc.Tries {
			gap := g.between(0, 50*time.Millisecond)
			if i >= sc.Threshold {
				gap = closed()
			}
			switch {
			case refunds:
			case i == 0 && g.chance(40):
				sc.First = "wrong"
			case i == 1 && sc.First == "wrong":
				g.add(Step{Who: "file", Op: "write", Arg: "right", Wait: "decided"})
				kdc("proof", any("18", "37"), 0)
				gap = g.between(1050*time.Millisecond, 1300*time.Millisecond)
				if i >= sc.Threshold {
					gap = closed()
				}
			case i == 0:
				kdc("proof", any("18", "37", "23"), 0)
			}
			arrive(1, "", "decided", gap)
		}
		if refunds {
			kdc("tgs", "ok", 0)
			gap := g.between(0, 50*time.Millisecond)
			if sc.Tries >= sc.Threshold {
				gap = closed()
			}
			arrive(1, "", "decided", gap)
			return
		}
		kdc("proof", "ok", 0)
		wait := g.between(1050*time.Millisecond, 1500*time.Millisecond)
		if sc.Tries >= sc.Threshold {
			wait = closed()
		}
		arrive(1, "", "decided", wait)
		arrive(1, "", "decided", LimitZ-wait+g.between(1050*time.Millisecond, 1300*time.Millisecond))
	case p < 62: // the TGT grows old
		sc.Life = 12
		arrive(1, how(), "", 0)
		if g.chance(30) {
			arrive(1, how(), "end", g.between(3500*time.Millisecond, 4500*time.Millisecond))
		}
		switch g.IntN(4) {
		case 0:
			kdc("renew", any("13", "60"), g.IntN(100))
		case 1:
			kdc("renew", any("13", "20", "32"), 0)
			kdc("as", any("18", "60"), g.IntN(100))
		case 2:
			kdc("renew", "ok", g.IntN(300))
			kdc("as", "ok", g.IntN(300))
		}
		arrive(1+g.IntN(2), how(), "end", g.between(700*time.Millisecond, 950*time.Millisecond))
		if g.chance(40) {
			arrive(1, how(), "decided", g.between(0, 100*time.Millisecond))
		}
		arrive(1, how(), "decided", g.between(2050*time.Millisecond, 2200*time.Millisecond))
	case p < 70: // only a fresh service ticket is good for longer than the TGT is young
		sc.Life = 15
		sc.Threshold = 2
		arrive(1, "connect", "", 0)
		deny(1)
		arrive(1, how(), "end", g.between(4700*time.Millisecond, 4900*time.Millisecond))
		for _, kind := range []string{"renew", "as"} {
			kdc(kind, any("ok", "60"), 1300)
		}
		arrive(1+g.IntN(2), how(), "end", g.between(1000*time.Millisecond, 1350*time.Millisecond))
		arrive(1, how(), "decided", g.between(2500*time.Millisecond, 2800*time.Millisecond))
	case p < 92: // the upstream proxy says 407
		if g.chance(40) {
			deny(1 + g.IntN(3))
			arrive(1+g.IntN(2), how(), "decided", 0)
		} else {
			arrive(1, how(), "", 0)
		}
		switch g.IntN(4) {
		case 0:
			kdc("tgs", any("60", "close", "31"), g.IntN(100))
		case 1:
			kdc("tgs", "ok", 50+g.IntN(300))
		}
		deny(1 + g.IntN(2))
		arrive(1+g.IntN(2), how(), "decided", g.between(0, 60*time.Millisecond))
		if g.chance(50) {
			deny(1)
			arrive(1, how(), "decided", g.between(0, 100*time.Millisecond))
		}
		if g.chance(50) {
			deny(1)
			arrive(1, "connect", "decided", closed())
		}
	case p < 96: // more requests than N find no password
		sc.Threshold = 1 + g.IntN(2)
		gap := time.Duration(0)
		if sc.First = "empty"; g.chance(50) { // a proxy may refuse to start without the file
			sc.First = "right"
			g.add(Step{Who: "file", Op: "write", Arg: "gone"})
			gap = g.between(1050*time.Millisecond, 1100*time.Millisecond)
		}
		for range sc.Threshold + 1 {
			arrive(1, "", "decided", gap)
			gap = g.between(0, 30*time.Millisecond)
		}
		g.add(Step{Who: "file", Op: "write", Arg: "right", Wait: "decided"})
		arrive(1, "", "decided", g.between(1050*time.Millisecond, 1500*time.Millisecond))
	default: // S passes while the KDC thinks
		sc.Setup = true
		kdc(any("as", "tgs"), "ok", int((LimitS + s).Milliseconds()))
		arrive(1, "connect", "decided", 0)
		if g.chance(50) {
			arrive(1, "connect", "as", 10*time.Millisecond)
		}
		arrive(1, how(), "decided", g.between(1700*time.Millisecond, 2000*time.Millisecond))
	}
}

// silentLife writes a scenario whose KDC gives no answer to a login or a renewal
// while an old TGT is held. The attempt may end, or go on with what else it may do.
func (g *generator) silentLife() {
	sc := g.s
	sc.First, sc.Threshold = "right", 3
	kdc := func(kind, arg, wait string) { g.add(Step{Who: "kdc", Op: kind, Arg: arg, Wait: wait}) }
	arrive := func(wait string, gap time.Duration) {
		g.add(Step{Who: "client", Op: "arrive", N: 1, Wait: wait, Gap: gap})
	}
	quiet := func() string { return []string{"close", "close", "lose"}[g.IntN(3)] }
	if g.chance(40) { // the TGT is in doubt, and no login brings another
		if g.chance(50) {
			sc.Tries = tries(3)
		}
		kdc("tgs", []string{"31", "44"}[g.IntN(2)], "")
		arrive("decided", 0)
		kdc("tgs", "ok", "decided")
		kdc([]string{"as", "proof"}[g.IntN(2)], quiet(), "decided")
	} else { // it is due
		sc.Life = 12
		arrive("", 0)
		switch g.IntN(3) {
		case 0:
			kdc("renew", quiet(), "decided")
		case 1:
			kdc("renew", "13", "decided")
			kdc([]string{"as", "proof"}[g.IntN(2)], quiet(), "decided")
		default:
			kdc("renew", quiet(), "decided")
			kdc([]string{"as", "proof"}[g.IntN(2)], quiet(), "decided")
		}
		arrive("end", g.between(700*time.Millisecond, 950*time.Millisecond))
	}
	arrive("decided", g.between(0, 300*time.Millisecond))
	for _, kind := range []string{"as", "proof"} {
		kdc(kind, "ok", "decided")
	}
	arrive("decided", g.between(1050*time.Millisecond, 2200*time.Millisecond))
}

// unreachableLife writes a scenario whose KDC cannot be reached for a while. The
// attempt fails without a packet, or it goes on with its search.
func (g *generator) unreachableLife() {
	sc := g.s
	sc.First, sc.Threshold = "right", 1
	net := func(arg, wait string, gap time.Duration) {
		g.add(Step{Who: "kdc", Op: "net", Arg: arg, Wait: wait, Gap: gap})
	}
	arrive := func(n int, wait string, gap time.Duration) {
		g.add(Step{Who: "client", Op: "arrive", N: n, Wait: wait, Gap: gap})
	}
	net("down", "", 0)
	arrive(1+g.IntN(2), "", 0)
	if g.chance(50) { // it is a failure like any other
		net("up", "decided", 0)
		arrive(1, "decided", g.between(1050*time.Millisecond, 1500*time.Millisecond))
	} else { // it comes back during the search of a patient proxy
		sc.Threshold = 1 + g.IntN(3)
		net("up", "", g.between(1200*time.Millisecond, 2000*time.Millisecond))
		arrive(1, "decided", g.between(0, 50*time.Millisecond))
	}
	arrive(1, "decided", g.between(LimitCB+1050*time.Millisecond, LimitCB+1250*time.Millisecond))
}

// loneLife writes a scenario in which M requests, each alone, lose the answer to
// their proof. With two requests a second proof could belong to an attempt of the
// other one. The next request may not make a proof.
func (g *generator) loneLife() {
	sc := g.s
	sc.First, sc.Threshold = "right", 3
	sc.Tries = tries(sc.Threshold)
	gap, wait := time.Duration(0), ""
	for range sc.Tries { // the KDC works again as soon as the request is decided
		g.add(Step{Who: "kdc", Op: "proof", Arg: []string{"close", "lose"}[g.IntN(2)], N: g.IntN(100), Wait: wait})
		wait = "decided"
		g.add(Step{Who: "client", Op: "arrive", N: 1, Wait: "decided", Gap: gap})
		gap = g.between(1050*time.Millisecond, 1300*time.Millisecond)
	}
	g.add(Step{Who: "kdc", Op: "proof", Arg: "ok", Wait: "decided"})
	g.add(Step{Who: "client", Op: "arrive", N: 1, Wait: "decided", Gap: gap})
}

// tries is M for a life with this N. TLC needs one value for all lives of a run.
func tries(threshold int) int { return map[int]int{2: 3, 3: 2}[threshold] }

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
const longLife = 20 * time.Second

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
	flags  map[string]bool // that the proxy knows

	Leaks, Notes []string // as in Rig
}

var kdcAddress = regexp.MustCompile(`(?m)^ +kdc = (\S+)$`)

// NewBreakerRig starts the KDC.
func NewBreakerRig(ctx context.Context, opt Options) (*BreakerRig, error) {
	kdc, err := env.StartKDC(ctx)
	if err != nil {
		return nil, fmt.Errorf("start the KDC: %w", err)
	}
	r := &BreakerRig{opt: opt, kdc: kdc, wrong: "battery-staple-2", keys: map[string][]byte{}, stalls: watchStalls()}
	whole := false
	defer func() {
		if !whole {
			r.Close()
		}
	}()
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
		if r.keys[name], err = krb.PasswordKey(password, kdc.Realm+kdc.User); err != nil {
			return nil, err
		}
	}
	if r.secret, err = serviceKey(kdc.Keytab); err != nil {
		return nil, err
	}
	if r.dir, err = os.MkdirTemp("", "lab-breaker-"); err != nil {
		return nil, err
	}
	if r.flags, err = knownFlags(ctx, opt.Bin, opt.Env); err != nil {
		return nil, err
	}
	r.Leaks, r.Notes = missingFlags(r.flags, opt.Known, BreakerDifferences)
	whole = true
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

	stream    net.Listener // the KDC as the proxy sees it
	datagrams net.PacketConn

	mu        sync.Mutex
	policy    map[string]Step
	exchanges int64
	open      map[string]int  // messages that the KDC has not answered, by kind
	lossy     map[string]bool // kinds of messages of which one got no answer
	clients   []*client
	deny      int                      // so many requests get a 407 from the upstream proxy
	lifetime  map[string]time.Duration // of each TGT, by its name
	end       time.Duration            // of the newest TGT, on the clock of the record
}

type client struct {
	id      int64
	conn    *net.TCPConn
	decided bool // it has an answer, or has left
}

func (r *BreakerRig) run(ctx context.Context, s *Scenario, starts chan struct{}) *Record {
	rec := newRecord(s, 0)
	l := &life{rig: r, rec: rec, done: make(chan struct{}), policy: map[string]Step{}, open: map[string]int{}, lossy: map[string]bool{},
		lifetime: map[string]time.Duration{}}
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
	release, err := l.startRelay(holdPort)
	if err != nil {
		return void(err)
	}
	defer release()
	defer func() { l.hush() }()
	defer close(l.done)
	conf := strings.ReplaceAll(r.conf, r.real, l.kdcEnd)
	if s.Life > 0 {
		conf = strings.Replace(conf, "[libdefaults]\n", fmt.Sprintf("[libdefaults]\n ticket_lifetime = %ds\n", s.Life), 1)
	}
	if err := os.WriteFile(k.Krb5Conf, []byte(conf), 0o600); err != nil {
		return void(err)
	}
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return void(err)
	}
	defer upstream.Close()
	go func() { _ = http.Serve(upstream, http.HandlerFunc(l.upstream)) }()

	args := append([]string{"-cb-threshold", strconv.Itoa(s.Threshold), "-cb-timeout", LimitCB.String()}, r.opt.Args...)
	if r.flags["password-tries"] && r.flags["password-pause"] {
		rec.Tries = s.Tries
		args = append(args, "-password-tries", strconv.Itoa(s.Tries), "-password-pause", LimitZ.String())
	}
	if s.Setup && r.flags["tunnel-setup-timeout"] {
		args = append(args, "-tunnel-setup-timeout", LimitS.String())
	}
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
		if st.Wait == "end" {
			if !l.beforeEnd(st.Gap) {
				rec.add(Event{Conn: "-", Kind: EvNote, Text: fmt.Sprintf("step %d: the TGT has no end soon", i+1)})
				continue
			}
			st.Gap = 0
		} else if st.Wait != "" && !l.await(ctx, st.Wait) {
			rec.add(Event{Conn: "-", Kind: EvNote, Text: fmt.Sprintf("step %d: %q did not come true", i+1, st.Wait)})
			continue
		}
		pause(st.Gap)
		if err := l.step(st); err != nil {
			return void(err)
		}
	}
	l.await(ctx, "decided")
	time.Sleep(l.quiet()) // for a message that nobody asked for
	rec.Stall = r.stalls.worst(began, time.Now())
	rec.add(Event{Conn: "-", Kind: EvDone})
	return rec
}

// quiet is how long the lab still looks after the last answer. A request that
// finds an old TGT or meets a 407 causes a message to the KDC within 1 s.
func (l *life) quiet() time.Duration {
	if l.rec.has(EvDeny, "") || l.rec.Scenario.Life > 0 {
		return Hard
	}
	return 150 * time.Millisecond
}

// beforeEnd waits until this long before the end of the TGT.
func (l *life) beforeEnd(d time.Duration) bool {
	l.mu.Lock()
	at := l.end - d
	l.mu.Unlock()
	left := at - l.rec.now()
	if at <= 0 || left > longLife {
		return false
	}
	time.Sleep(left)
	return true
}

// holdPort takes a TCP port with a socket that never listens. So nobody else gets
// the port while the KDC is out of reach, and whoever connects is refused.
func holdPort() (port int, release func(), err error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, nil, err
	}
	release = func() { _ = syscall.Close(fd) }
	if err = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err == nil {
		err = syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
	}
	if err != nil {
		release()
		return 0, nil, err
	}
	name, err := syscall.Getsockname(fd)
	if err != nil {
		release()
		return 0, nil, err
	}
	return name.(*syscall.SockaddrInet4).Port, release, nil
}

// A TCP port may already be busy on UDP. Try another pair before
// publishing the address. After that, a restart must use the same pair.
func (l *life) startRelay(reserve func() (int, func(), error)) (func(), error) {
	var err error
	for range 10 {
		port, release, e := reserve()
		if e != nil {
			return nil, e
		}
		l.kdcEnd = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		if err = l.listen(l.kdcEnd); err == nil {
			return release, nil
		}
		release()
		if !errors.Is(err, syscall.EADDRINUSE) {
			break
		}
	}
	return nil, err
}

// listenBoth serves a held port with TCP and with UDP.
func listenBoth(addr string) (stream net.Listener, datagrams net.PacketConn, err error) {
	for range 10 {
		if stream, err = net.Listen("tcp", addr); err != nil {
			return nil, nil, err
		}
		if datagrams, err = net.ListenPacket("udp", stream.Addr().String()); err == nil {
			return stream, datagrams, nil
		}
		_ = stream.Close()
		time.Sleep(20 * time.Millisecond)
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
			if err := l.arrive(st.Arg); err != nil {
				return err
			}
		}
	case "file":
		l.rec.add(Event{Conn: "p", Kind: EvFile, Text: st.Arg})
		return l.write(st.Arg)
	case "upstream":
		l.mu.Lock()
		l.deny = st.N
		l.mu.Unlock()
	case "kdc":
		if st.Op == "net" {
			return l.net(st.Arg)
		}
		l.mu.Lock()
		l.policy[st.Op] = st
		delete(l.lossy, st.Op)
		l.mu.Unlock()
		l.rec.add(Event{Conn: "k", Kind: EvPolicy, Num: int64(st.N), Text: st.Op + " " + st.Arg})
	}
	return nil
}

// net closes the port of the KDC, or opens it again.
func (l *life) net(what string) error {
	if what == "down" {
		l.rec.add(Event{Conn: "k", Kind: EvNet, Text: what})
		l.hush()
		return nil
	}
	if err := l.listen(l.kdcEnd); err != nil {
		return fmt.Errorf("open the port of the KDC again: %w", err)
	}
	l.rec.add(Event{Conn: "k", Kind: EvNet, Text: what})
	return nil
}

// listen serves the KDC at this address, for TCP and for UDP.
func (l *life) listen(addr string) error {
	stream, datagrams, err := listenBoth(addr)
	if err != nil {
		return err
	}
	l.stream, l.datagrams = stream, datagrams
	go l.serveStreams(stream)
	go l.serveDatagrams(datagrams)
	return nil
}

func (l *life) hush() {
	_ = l.stream.Close()
	_ = l.datagrams.Close()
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
		limit = LimitL + 3*time.Second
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

// arrive sends one request and reads its answer in the background. Without a
// method, requests with an even number are plain.
func (l *life) arrive(method string) error {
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
	if method == "" {
		method = []string{"plain", "connect"}[c.id%2]
	}
	if method == "plain" {
		text = fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, target)
	}
	l.rec.add(Event{Conn: name, Kind: EvArrive, Num: c.id, Text: method})
	if _, err := conn.Write([]byte(text)); err != nil {
		return err
	}
	go func() {
		defer conn.Close()
		var got []byte
		buf := make([]byte, 16<<10)
		_ = conn.SetReadDeadline(time.Now().Add(LimitL + 5*time.Second))
		first := time.Duration(0)
		start := 0
		for !complete(got[start:]) {
			n, err := conn.Read(buf)
			read := l.rec.now()
			prev := len(got)
			got = append(got, buf[:n]...)
			start = len(got) - len(skipInterim(string(got[start:])))
			if n > 0 && start >= prev {
				first = read
			}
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
			h, _, _ := finalAnswer(string(got))
			l.rec.add(Event{Conn: name, Kind: EvHead, Num: int64(h.status), Text: string(got), T0: first})
		} else {
			l.rec.add(Event{Conn: name, Kind: EvReset, Num: c.id, Text: "no answer"})
		}
	}()
	return nil
}

// finalAnswer skips any interim responses for the verdict. The record
// retains the whole wire response for the marker check.
func finalAnswer(raw string) (head, string, bool) {
	section, rest, ok := strings.Cut(skipInterim(raw), "\r\n\r\n")
	return parseHead(section), rest, ok
}

func skipInterim(raw string) string {
	for {
		section, rest, ok := strings.Cut(raw, "\r\n\r\n")
		h := parseHead(section)
		if !ok || h.status/100 != 1 || h.status == 101 {
			return raw
		}
		raw = rest
	}
}

// A persistent connection need not close after a chunked refusal.
func complete(raw []byte) bool {
	h, content, ok := finalAnswer(string(raw))
	if !ok {
		return false
	}
	b := newBody(h)
	b.take([]byte(content))
	return b.whole || b.bad != ""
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

// upstream is the upstream proxy. It refuses each CONNECT, so no tunnel stays,
// and some requests with a 407.
func (l *life) upstream(w http.ResponseWriter, req *http.Request) {
	id, _ := strconv.ParseInt(strings.TrimPrefix(strings.Split(req.Host, ".")[0], "x"), 10, 64)
	text, ticket, err := authenticator(l.rig.secret, req.Header.Get("Proxy-Authorization"))
	if err != nil {
		l.rec.add(Event{Conn: "u", Kind: EvBad, Num: id, Text: "a request without a good token: " + err.Error()})
	} else {
		l.rec.add(Event{Conn: "u", Kind: EvToken, Num: id, Text: text, Ticket: ticket})
	}
	w.Header().Set("X-Lab", "1")
	w.Header().Set("Content-Length", "0")
	l.mu.Lock()
	denied := err == nil && l.deny > 0
	if denied {
		l.deny--
	}
	l.mu.Unlock()
	if denied {
		w.Header().Set("Proxy-Authenticate", "Negotiate")
		l.rec.add(Event{Conn: "u", Kind: EvDeny, Num: id})
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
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
				if !awaited(c) {
					return // the proxy has given up, so it cannot read this answer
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

// awaited reports whether the proxy still has its end of c open.
func awaited(c net.Conn) bool {
	k, err := kernel()
	if err != nil {
		return true
	}
	s, err := k.ask(c.RemoteAddr().(*net.TCPAddr), c.LocalAddr().(*net.TCPAddr))
	return err != nil || s.found && s.state == 1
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
			if s.counters && s.rx == 0 {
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
			if _, err := krb.Open(key, m.proof, krb.UsageTimestamp); err == nil {
				value = name
			}
		}
		text = fmt.Sprintf("proof %s %s", value, digest(string(m.proof)))
	}
	l.mu.Lock()
	l.exchanges++
	x = l.exchanges
	st := l.policy[kind]
	if own, ok := l.policy["renew"]; ok && m.kind == "renew" {
		st = own
	}
	if slices.Contains([]string{"close", "lose", "silent"}, st.Arg) {
		l.lossy[kind] = true
	}
	l.rec.add(Event{Conn: "k", Kind: EvAsked, Num: x, Text: text, ID: m.id, Ticket: m.ticket})
	l.open[kind]++
	l.mu.Unlock()
	answer := func(kindOfEvent, text string) {
		l.mu.Lock()
		l.open[kind]--
		l.rec.add(Event{Conn: "k", Kind: kindOfEvent, Num: x, Text: text})
		l.mu.Unlock()
	}
	// said records an answer that the proxy gets, with the times of its ticket.
	said := func(reply kdcMessage) {
		e := Event{Conn: "k", Kind: EvSaid, Num: x, Text: meaning(m, reply), Ticket: reply.ticket}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.open[kind]--
		if reply.ticket != "" {
			if err := l.times(m, reply, &e); err != nil {
				l.rec.add(Event{Conn: "k", Kind: EvBad, Num: x, Text: "the ticket of the lab's KDC: " + err.Error()})
			}
		}
		l.rec.add(e)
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
		said(readKDCMessage(reply))
		return x, reply, true
	}
	code, _ := strconv.ParseInt(st.Arg, 10, 64)
	reply = kdcError(code, l.rig.kdc.Realm, markText)
	said(readKDCMessage(reply))
	return x, reply, true
}

// times puts the times of a granted ticket into e. The lab cannot read those of
// a renewed TGT, but the KDC gives it the lifetime of the old one from now on.
// Needs mu.
func (l *life) times(asked, got kdcMessage, e *Event) error {
	var g grant
	var err error
	switch asked.kind {
	case "renew":
		g.start = time.Now().Truncate(time.Second)
		g.end, g.renewable = g.start.Add(l.lifetime[asked.ticket]), true
		if l.lifetime[asked.ticket] == 0 {
			err = errors.New("a TGT that the lab does not know was renewed")
		}
	case "tgs":
		g, err = readGrant(l.rig.secret, got.part)
	default:
		g, err = readGrant(l.rig.keys["right"], got.part)
	}
	if err != nil {
		return err
	}
	life := g.end.Sub(g.start)
	e.End, e.Renew = l.rec.at(g.end), g.renewable
	if asked.kind != "tgs" {
		e.Due = e.End - life/6
		l.lifetime[got.ticket], l.end = life, e.End
	}
	return nil
}

// markText stands in the lab's own KDC errors. BREAKER-14 keeps it from clients.
const markText = "mark-of-the-kdc"

// meaning is the name that Breaker.tla has for an answer.
func meaning(asked, said kdcMessage) string {
	code := strconv.FormatInt(said.code, 10)
	if code == "6" || code == "7" || code == "23" {
		return "named"
	}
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
