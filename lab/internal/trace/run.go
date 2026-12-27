package trace

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// Options say which proxy is judged and how.
type Options struct {
	Bin     string
	Env     map[string]string
	Args    []string // extra flags for the proxy
	LimitF  time.Duration
	Jobs    int
	Known   []Difference
	Log     func(format string, args ...any)
	Verbose bool
}

// Rig is what all scenarios of a run share: a KDC and the certificates.
type Rig struct {
	opt  Options
	kdc  *env.KDC
	dir  string
	cert tls.Certificate
	// wrongCert is one that the proxy must not accept.
	wrongCert tls.Certificate
	caPath    string
	stalls    *stalls
	flags     map[string]bool // that the proxy knows

	Leaks []string // faults that belong to a process and not to one exchange
	Notes []string
	mu    sync.Mutex
}

func NewRig(ctx context.Context, opt Options) (*Rig, error) {
	if opt.Jobs <= 0 {
		opt.Jobs = 24
	}
	if opt.LimitF == 0 {
		opt.LimitF = 5 * time.Second
	}
	if opt.Log == nil {
		opt.Log = func(string, ...any) {}
	}
	kdc, err := env.StartKDC(ctx)
	if err != nil {
		return nil, fmt.Errorf("start the KDC: %w", err)
	}
	r := &Rig{opt: opt, kdc: kdc, stalls: watchStalls()}
	whole := false
	defer func() {
		if !whole {
			r.Close()
		}
	}()
	if r.dir, err = os.MkdirTemp("", "lab-trace-"); err != nil {
		return nil, err
	}
	if err := r.makeCert(); err != nil {
		return nil, err
	}
	if r.flags, err = knownFlags(ctx, opt.Bin, opt.Env); err != nil {
		return nil, err
	}
	r.Leaks, r.Notes = missingFlags(r.flags, opt.Known, Differences)
	whole = true
	return r, nil
}

var flagLine = regexp.MustCompile(`(?m)^\s*--?([a-z][a-z0-9-]*)`)

// knownFlags asks the proxy for its help text and reads the names of the flags.
func knownFlags(ctx context.Context, bin string, vars map[string]string) (map[string]bool, error) {
	ctx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, bin, "-help")
	cmd.Env = os.Environ()
	for k, v := range vars {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	text, _ := cmd.CombinedOutput() // a help text may come with any exit code
	flags := map[string]bool{}
	for _, m := range flagLine.FindAllStringSubmatch(string(text), -1) {
		flags[m[1]] = true
	}
	if !flags["proxy"] {
		return nil, fmt.Errorf("%s -help does not list the flags of the proxy: %.200q", bin, text)
	}
	return flags, nil
}

// missingFlags returns the flags that the rules demand and the proxy lacks: as a
// fault, or as a note if that is a known difference.
func missingFlags(flags map[string]bool, known, area []Difference) (faults, notes []string) {
	for _, d := range area {
		if d.Flag == "" || flags[d.Flag] {
			continue
		}
		text := fmt.Sprintf("%s: the proxy has no flag -%s", d.Rule, d.Flag)
		if isKnown(known, d.ID) {
			notes = append(notes, text+", so nothing here tests what it limits (known difference "+d.ID+")")
		} else {
			faults = append(faults, text)
		}
	}
	return faults, notes
}

func (r *Rig) Close() {
	close(r.stalls.stop)
	_ = r.kdc.Stop()
	_ = os.RemoveAll(r.dir)
}

// makeCert makes a CA that the proxy trusts and a certificate of the upstream
// proxy, and another one that no CA has signed.
func (r *Rig) makeCert() error {
	sign := func(serial int64, name string, parent *x509.Certificate, by *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, BasicConstraintsValid: true,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		}
		if parent == nil {
			tmpl.IsCA, tmpl.KeyUsage = true, x509.KeyUsageCertSign
			parent, by = tmpl, key
		} else {
			tmpl.KeyUsage, tmpl.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.DNSNames, tmpl.IPAddresses = []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, by)
		if err != nil {
			return nil, nil, err
		}
		cert, err := x509.ParseCertificate(der)
		return cert, key, err
	}
	for i, to := range []*tls.Certificate{&r.cert, &r.wrongCert} {
		ca, caKey, err := sign(1, fmt.Sprintf("lab trace CA %d", i), nil, nil)
		if err != nil {
			return err
		}
		leaf, key, err := sign(2, "localhost", ca, caKey)
		if err != nil {
			return err
		}
		*to = tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}
		if i == 0 {
			r.caPath = filepath.Join(r.dir, "ca.pem")
			if err := os.WriteFile(r.caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

// rigKey groups the scenarios that can share one proxy process.
func rigKey(s *Scenario, place int) string {
	key := s.Mode + "/" + s.Link
	if s.Off {
		key += "/off"
	}
	if s.Mode == "upstream" && s.Far != "accept" {
		key += "/" + s.Far
	}
	if s.Setup {
		key += "/setup"
	}
	if s.Solo() || s.Crowd > 0 {
		key += fmt.Sprintf("/own-%d", place)
	}
	return key
}

// silentAddr returns an address whose kernel drops every new connection,
// because the queue of a listener that never accepts is full.
func silentAddr() (string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	sc, err := ln.(*net.TCPListener).SyscallConn()
	if err != nil {
		return "", nil, err
	}
	var lerr error
	if err := sc.Control(func(fd uintptr) { lerr = syscall.Listen(int(fd), 0) }); err != nil || lerr != nil {
		return "", nil, errors.Join(err, lerr)
	}
	var held []net.Conn
	for range 4 {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 100*time.Millisecond)
		if err != nil {
			return ln.Addr().String(), func() {
				for _, c := range held {
					_ = c.Close()
				}
				_ = ln.Close()
			}, nil
		}
		held = append(held, c)
	}
	return "", nil, errors.New("the kernel does not let the queue of a listener fill up")
}

func (r *Rig) start(ctx context.Context, key string, s *Scenario) (*rig, func(), error) {
	g := &rig{key: key, live: map[uint32]*exchange{}, over: map[uint32]time.Time{}, clients: map[string][]*exchange{}, own: r, freed: make(chan struct{}, 16)}
	var closers []func()
	stop := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}
	port, err := env.FreePort()
	if err != nil {
		return nil, stop, err
	}
	g.closed = fmt.Sprintf("127.0.0.1:%d", port)
	drain := s.drain()
	if s.Minus {
		drain = -time.Second
	}
	args := []string{"-dial-timeout", LimitC.String(), "-drain-timeout", drain.String()}
	if s.Setup {
		args = append(args, "-tunnel-setup-timeout", LimitS.String())
	}
	if s.Crowd > 0 {
		args = append(args, "-max-conns", strconv.Itoa(s.Crowd))
	}
	if s.Off {
		args = append(args, "-response-timeout", "0", "-idle-timeout", "0")
	} else {
		args = append(args, "-response-timeout", LimitR.String(), "-idle-timeout", LimitT.String())
	}
	upstream := g.closed
	if s.Mode == "direct" || s.Far == "ignore" {
		dead, free, err := silentAddr()
		if err != nil {
			return nil, stop, err
		}
		closers = append(closers, free)
		g.dead = dead
		if s.Mode == "upstream" {
			upstream = dead
		}
	}
	if s.Mode == "direct" {
		args = append(args, "-noproxy", "*", "-connect-ports", "*")
	} else if s.Far == "accept" || s.Far == "alert" || s.Far == "badcert" || s.Far == "nottls" || s.Far == "hang" {
		ln, err := listen(false)
		if err != nil {
			return nil, stop, err
		}
		closers = append(closers, func() { _ = ln.Close() })
		g.upstream, upstream = ln, ln.Addr().String()
	}
	if s.Link != "plain" {
		args = append(args, "-upstream-tls", "-upstream-ca", r.caPath)
		version := uint16(tls.VersionTLS13)
		if s.Link == "tls12" {
			version = tls.VersionTLS12
		}
		g.tlsConf = &tls.Config{Certificates: []tls.Certificate{r.cert}, MinVersion: version, MaxVersion: version}
		if s.Far == "badcert" {
			g.tlsConf.Certificates[0] = r.wrongCert
		}
	}
	g.upstreamAddr = upstream
	args = append(args, r.opt.Args...)
	if g.upstream != nil {
		switch s.Far {
		case "hang", "nottls", "alert":
			go g.neverTLS(s.Far)
		default:
			go g.serve()
		}
	}
	pctx := ctx
	if len(r.opt.Env) > 0 {
		pctx = env.WithEnv(ctx, r.opt.Env)
	}
	g.proxy, err = env.StartProxy(pctx, r.opt.Bin, r.kdc, upstream, env.Limits{Workers: 2}, args...)
	if err != nil {
		return nil, stop, err
	}
	closers = append(closers, func() { _ = g.proxy.Stop() })
	if g.upstream != nil && s.Far == "accept" {
		// The first request logs in at the KDC. It must not count against R.
		if err := warm(g.proxy.Addr); err != nil {
			return nil, stop, fmt.Errorf("%w\n%s", err, tail(string(g.proxy.Stderr()), 10))
		}
	}
	return g, stop, nil
}

func warm(addr string) error {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte(request("good", "warm.test:443", 0))); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 403") {
		return fmt.Errorf("the proxy did not pass on the refusal of a first CONNECT: %q, %v", buf[:n], err)
	}
	return nil
}

// Run plays the scenarios and returns their records in the same order.
func (r *Rig) Run(ctx context.Context, scenarios []*Scenario) ([]*Record, error) {
	groups := map[string][]int{}
	var keys []string
	scenarios = slices.Clone(scenarios)
	for i, s := range scenarios {
		if s.Setup && !r.flags["tunnel-setup-timeout"] {
			s = s.clone()
			s.Setup = false
			scenarios[i] = s
		}
		k := rigKey(s, i)
		if groups[k] == nil {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], i)
	}
	records := make([]*Record, len(scenarios))
	slots := make(chan struct{}, r.opt.Jobs)
	starts, solos := make(chan struct{}, 3), make(chan struct{}, 8)
	errs := make(chan error, len(keys))
	var wg sync.WaitGroup
	for _, k := range keys {
		wg.Go(func() {
			solo := scenarios[groups[k][0]].Solo()
			if solo {
				solos <- struct{}{}
				defer func() { <-solos }()
			}
			// The start of a process costs more than an exchange.
			starts <- struct{}{}
			g, stop, err := r.start(ctx, k, scenarios[groups[k][0]])
			<-starts
			defer stop()
			if err != nil {
				errs <- fmt.Errorf("%s: %w", k, err)
				return
			}
			base := openSockets(g.proxy.PID)
			quit := make(chan struct{})
			go g.watch(quit)
			var each sync.WaitGroup
			for _, i := range groups[k] {
				slots <- struct{}{}
				each.Go(func() {
					defer func() { <-slots }()
					records[i] = g.run(ctx, scenarios[i], r)
				})
			}
			each.Wait()
			if !solo {
				r.leaks(g, base, len(groups[k]))
			}
			close(quit)
			if !solo {
				r.end(g)
			}
		})
	}
	wg.Wait()
	close(errs)
	var all []error
	for err := range errs {
		all = append(all, err)
	}
	return records, errors.Join(all...)
}

// openSockets counts the sockets of a process. Other descriptors say nothing:
// the Go runtime keeps pipes for splice(2) until the next garbage collection.
func openSockets(pid int) int {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	list, err := os.ReadDir(dir)
	if err != nil {
		return -1
	}
	n := 0
	for _, e := range list {
		if target, _ := os.Readlink(filepath.Join(dir, e.Name())); strings.HasPrefix(target, "socket:") {
			n++
		}
	}
	return n
}

// leftSockets counts the TCP sockets of a process by state.
func leftSockets(pid int) string {
	names := map[string]string{"01": "established", "04": "FIN-WAIT-1", "05": "FIN-WAIT-2", "07": "closed", "08": "CLOSE-WAIT", "09": "LAST-ACK", "0A": "listening"}
	states := map[string]string{} // by inode
	for _, file := range []string{"tcp", "tcp6"} {
		data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/net/%s", pid, file))
		for line := range strings.Lines(string(data)) {
			if f := strings.Fields(line); len(f) > 9 && f[0] != "sl" {
				states["socket:["+f[9]+"]"] = cmp.Or(names[f[3]], "state "+f[3])
			}
		}
	}
	list, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	count := map[string]int{}
	for _, e := range list {
		target, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, e.Name()))
		if s := states[target]; s != "" {
			count[s]++
		} else if strings.HasPrefix(target, "socket:") {
			count["closed or not TCP"]++
		}
	}
	return strings.TrimPrefix(fmt.Sprint(count), "map")
}

// leaks looks at the process after all its exchanges are over (TUNNEL-18).
func (r *Rig) leaks(g *rig, base, exchanges int) {
	var now int
	for deadline := time.Now().Add(r.opt.LimitF + Hard); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if now = openSockets(g.proxy.PID); now <= base+4 {
			break
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if now > base+4 && base > 0 {
		r.Leaks = append(r.Leaks, fmt.Sprintf("TUNNEL-18: %s: %d sockets before and %d after %d exchanges that are over; TCP: %s", g.key, base, now, exchanges, leftSockets(g.proxy.PID)))
	}
	if now < 0 && base > 0 {
		r.Leaks = append(r.Leaks, fmt.Sprintf("%s: the process died: %s", g.key, tail(string(g.proxy.Stderr()), 5)))
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.stray {
		if !strings.HasPrefix(s, "TUNNEL-") {
			s = "TUNNEL-8: " + s
		}
		r.Leaks = append(r.Leaks, s+" ("+g.key+")")
	}
}

// end stops a process whose exchanges are over, and reads its last lines. The
// rules name no time for them before the end of the process.
func (r *Rig) end(g *rig) {
	_ = g.proxy.Signal(syscall.SIGTERM)
	if _, err := g.proxy.Wait(LimitD + Hard); err != nil && strings.Contains(err.Error(), "still running") {
		r.mu.Lock()
		r.Leaks = append(r.Leaks, fmt.Sprintf("TUNNEL-17: %s: the process runs on for more than D after the signal, and no exchange is left", g.key))
		r.mu.Unlock()
		return
	}
	g.readLog()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, list := range g.clients {
		for _, x := range list {
			x.rec.add(Event{Conn: "p", Kind: EvOver})
		}
	}
}

// watch records when the proxy gives up its sockets, and what it holds for a
// side that does not read.
func (g *rig) watch(quit chan struct{}) {
	missing := map[*link]int{}
	for {
		select {
		case <-quit:
			return
		case <-time.After(5 * time.Millisecond):
		}
		g.readLog()
		g.mu.Lock()
		var live []*exchange
		for _, x := range g.live {
			live = append(live, x)
		}
		g.mu.Unlock()
		for _, x := range live {
			check := func(l *link, name string) {
				if l == nil || l.closed.Load() || missing[l] > 1 {
					return
				}
				p, err := l.peer()
				if err != nil {
					return
				}
				if !p.gone() {
					missing[l] = 0
					l.written.Store(max(l.written.Load(), p.written))
					return
				}
				if missing[l]++; missing[l] == 2 {
					x.rec.add(Event{Conn: name, Kind: EvGone})
				}
			}
			x.mu.Lock()
			client, far := x.client, append([]*farSide(nil), x.far...)
			x.mu.Unlock()
			check(client, "c")
			for _, f := range far {
				check(f.link, f.name)
				x.took("up", client, client)
				x.took("down", f.link, client)
			}
			if x.sc.Block {
				for _, dir := range []string{"up", "down"} {
					if e, ok := x.probe(dir); ok {
						x.probed(e)
					}
				}
			}
		}
	}
}

// took writes down that the proxy has received a byte that does not come out.
// The kernel tells: nothing is left on the way, and nothing in the proxy's TCP.
func (x *exchange) took(dir string, from, client *link) {
	off, since := x.rec.owed(dir)
	if off == 0 || client == nil || time.Since(since) < 150*time.Millisecond || x.status.Load()/100 != 2 || from.closed.Load() || from.pending.Load() > 0 {
		return
	}
	if _, out := from.queued(); out > 0 {
		return
	}
	text := "arrived"
	if p, err := from.peer(); err == nil && p.found && p.rx == 0 {
		text = "read"
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	e := Event{Conn: "p", Kind: EvTook, Dir: dir, Off: off, Text: text}
	if x.taken == nil {
		x.taken = map[string]Event{}
	}
	if o := x.taken[dir]; o.Off != off || o.Text != text {
		x.taken[dir] = e
		x.rec.add(e)
	}
}

// probed writes a probe down if it differs from the last one of its stream.
func (x *exchange) probed(e Event) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.last == nil {
		x.last = map[string]Event{}
	}
	if o, ok := x.last[e.Dir]; ok && o.Off == e.Off && o.Num == e.Num {
		return
	}
	x.last[e.Dir] = e
	x.rec.add(e)
}

// run plays one scenario.
func (g *rig) run(ctx context.Context, sc *Scenario, r *Rig) *Record {
	x := newExchange(g, sc)
	rec := x.rec
	defer func() {
		rec.Stall = r.stalls.worst(rec.start, time.Now())
		x.finish()
	}()
	if err := x.open(); err != nil {
		rec.Void = err.Error()
		return rec
	}
	if sc.Crowd > 0 {
		leave, err := x.fill()
		defer leave()
		if err != nil {
			rec.Void = "clients that take the places: " + err.Error()
			return rec
		}
	}
	if err := x.connect(ctx); err != nil {
		rec.Void = "connect to the proxy: " + err.Error()
		return rec
	}
	exited := make(chan struct{})
	if sc.Solo() {
		go func() {
			defer close(exited)
			if _, err := g.proxy.Wait(time.Minute); err == nil || !strings.Contains(err.Error(), "still running") {
				rec.add(Event{Conn: "p", Kind: EvExit})
			}
		}()
	}
	for i, st := range sc.Steps {
		if st.Wait != "" && !x.await(st.Wait, LimitR+Hard) {
			rec.add(Event{Conn: "-", Kind: EvNote, Text: fmt.Sprintf("step %d: %q did not come true", i+1, st.Wait)})
			continue
		}
		pause(st.Gap)
		if (st.Op == "rst" || st.Op == "barefin") && st.Wait != "" && sc.Link == "plain" {
			for _, dir := range []string{"up", "down"} {
				if e, ok := x.probe(dir); ok {
					x.probed(e)
				}
			}
		}
		if !x.step(st) {
			rec.add(Event{Conn: "-", Kind: EvNote, Text: fmt.Sprintf("step %d is not possible any more: %s", i+1, st)})
		}
	}
	x.drained(100 * time.Millisecond)
	x.settle(sc.Limits)
	// In the end the client goes away. Then nothing of the exchange may stay.
	if !sc.Solo() && !x.client.closed.Load() && !rec.has(EvGone, "c") {
		x.step(Step{Who: "client", Op: "rst"})
		x.settle(false)
		// Its log line is worth more before the lab closes the far side too.
		open := newTimeline(&Record{Scenario: sc, Events: rec.snapshot()}, rec.now()).open()
		for end := time.Now().Add(200 * time.Millisecond); open && !rec.has(EvLog, "") && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
	}
	x.look()
	if sc.Solo() {
		select {
		case <-exited:
		case <-time.After(LimitD + 2*Hard):
		}
		time.Sleep(20 * time.Millisecond) // the readers see the last FIN
		g.readLog()
	}
	rec.add(Event{Conn: "-", Kind: EvDone})
	return rec
}

// drained waits until the acts that are queued have happened. One that is stuck
// in a full buffer may stay behind.
func (x *exchange) drained(limit time.Duration) {
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(100 * time.Microsecond) {
		f := x.lastFar()
		if x.client.pending.Load() == 0 && (f == nil || f.link.pending.Load() == 0) {
			return
		}
	}
}

// look reads what a side that stopped reading has got when the proxy closed its
// connection, and how that connection ended.
func (x *exchange) look() {
	links := map[string]*link{"c": x.client}
	if f := x.lastFar(); f != nil {
		links[f.name] = f.link
	}
	for name, l := range links {
		if !l.stopped() || !x.rec.has(EvGone, name) {
			continue
		}
		x.rec.add(Event{Conn: name, Kind: EvLook})
		l.pause(false)
		for deadline := time.Now().Add(200 * time.Millisecond); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if x.rec.has(EvEnd, name) || x.rec.has(EvReset, name) {
				break
			}
		}
	}
}

// settle waits until no demand is open, or none can be met any more.
func (x *exchange) settle(limits bool) {
	limitF, known := x.rig.own.opt.LimitF, x.rig.own.opt.Known
	for deadline := time.Now().Add(limitF + LimitT + 2*Hard); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		waiting := false
		now := x.rec.now()
		for _, f := range Limits(&Record{Scenario: x.sc, Events: x.rec.snapshot()}, now, limitF) {
			if f.Verdict == Waiting && (limits || !f.Clock || now < f.Watch) && !isKnown(known, f.Known) {
				waiting = true
			}
		}
		if !waiting {
			return
		}
	}
}

func pause(d time.Duration) {
	if d > 2*time.Millisecond {
		time.Sleep(d - time.Millisecond)
		d = time.Millisecond
	}
	for start := time.Now(); time.Since(start) < d; {
	}
}
