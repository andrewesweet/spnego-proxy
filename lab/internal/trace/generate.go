package trace

import (
	"math/rand/v2"
	"slices"
	"time"
)

// Focus narrows the generator, for a check of one mode or link.
type Focus struct {
	Modes []string
	Links []string
}

// Keep the published seed numbers. A normal run adds a short series for
// each rare outcome. Longer runs then resume the ordinary random draws.
const (
	tunnelDraws  = 300
	breakerDraws = 100
	cutEnd       = tunnelDraws + 10
	tunnelCount  = cutEnd + 4
	breakerCount = breakerDraws + 16
)

// generator writes one scenario. It only chooses events of the environment, and
// it prefers to put two of them close together or next to a limit.
type generator struct {
	*rand.Rand
	s *Scenario

	clientOver, farOver bool // ended or reset
	clientDead, farDead bool
}

// Generate returns scenario number index of a seed. The same pair always gives
// the same scenario.
func Generate(seed uint64, index int, focus Focus) *Scenario {
	if s := promised(seed, index, focus); s != nil {
		return s
	}
	g := &generator{Rand: rand.New(rand.NewPCG(seed, uint64(index)))}
	s := &Scenario{Seed: seed, Index: index, Mode: "upstream", Link: "plain", Far: "accept", Request: "good"}
	g.s = s
	if g.chance(35) {
		s.Mode = "direct"
	}
	if len(focus.Modes) > 0 {
		s.Mode = focus.Modes[g.IntN(len(focus.Modes))]
	}
	if s.Mode == "upstream" {
		links := []string{"plain", "plain", "tls13", "tls12"}
		if len(focus.Links) > 0 {
			links = focus.Links
		}
		s.Link = links[g.IntN(len(links))]
	}
	s.Off = g.chance(25)
	signal := g.chance(5)
	switch {
	case g.chance(6):
		classes := []string{"host", "host", "length", "te", "both", "zero"}
		if s.Mode == "upstream" {
			classes = append(classes, "port", "port")
		}
		s.Request = classes[g.IntN(len(classes))]
	case g.chance(6) && s.Link != "plain" && !signal:
		s.Far = []string{"badcert", "nottls", "hang", "alert"}[g.IntN(4)]
	case g.chance(8) && s.Link == "plain" && !signal:
		s.Far = "refuse"
		if g.chance(50) {
			s.Far = "ignore"
		} else if s.Mode == "direct" && g.chance(50) {
			s.Far = "nxdomain"
		}
	}
	g.before()
	if s.Far == "accept" && (s.Request == "good" || s.Request == "zero") {
		if s.Mode == "upstream" {
			g.upstream()
		} else {
			g.tunnel("connected")
		}
	} else if g.chance(40) {
		g.client()
	}
	if signal {
		g.signal()
	}
	// Only a clock ends a far side that never answers.
	if g.chance(12) || s.Far == "ignore" || s.Far == "hang" {
		s.Limits = true
	}
	return s
}

// promised returns a scenario that aims at one of the promises that became rules
// later, or nil for most numbers. It draws from numbers of its own, so the other
// scenarios of a seed stay as they were.
func promised(seed uint64, index int, focus Focus) *Scenario {
	g := &generator{Rand: rand.New(rand.NewPCG(seed, 1<<40+uint64(index)))}
	s := &Scenario{Seed: seed, Index: index, Mode: "upstream", Link: "plain", Far: "accept", Request: "good"}
	g.s = s
	kind := g.IntN(100)
	links := []string{"plain", "plain", "plain", "tls13", "tls12"}
	if len(focus.Links) > 0 {
		links = focus.Links
	}
	s.Link = links[g.IntN(len(links))]
	// Each seed exercises all three TLS failures and a full listener.
	if index >= cutEnd && index < tunnelCount && (len(focus.Modes) == 0 || slices.Contains(focus.Modes, "upstream")) {
		if index == cutEnd && (len(focus.Links) == 0 || slices.Contains(focus.Links, "plain")) {
			s.Crowd, s.Off, s.Link, s.Full, s.Limits = 2, true, "plain", true, true
			s.EndEarly = g.chance(50)
			return s
		}
		if index > cutEnd && (len(focus.Links) == 0 || s.Link != "plain") {
			if s.Link == "plain" {
				s.Link = "tls13"
			}
			s.Far = []string{"alert", "badcert", "nottls"}[index-cutEnd-1]
			return s
		}
	}
	// Only a reset distinguishes this cut from a whole refusal.
	if index >= tunnelDraws && index < cutEnd && (len(focus.Modes) == 0 || slices.Contains(focus.Modes, "upstream")) {
		s.Off = g.chance(30)
		g.add(Step{Who: "far", Op: "reply", Arg: "403close", Wait: "asked"})
		if index%2 == 1 {
			g.add(Step{Who: "far", Op: "body", N: 1 + g.IntN(30), Gap: g.gap()})
		}
		g.add(Step{Who: "far", Op: "rst", Wait: "answered", Gap: g.between(15*time.Millisecond, 35*time.Millisecond)})
		return s
	}
	if kind >= 36 || len(focus.Modes) > 0 && focus.Modes[0] == "direct" {
		return nil
	}
	reply := func(arg string, n int, wait string, gap time.Duration) {
		g.add(Step{Who: "far", Op: "reply", Arg: arg, N: n, Wait: wait, Gap: gap})
	}
	first := Step{Wait: "asked", Gap: g.gap()}
	switch {
	case kind < 6: // the outcome is not settled, whatever comes, until S has passed
		s.Setup, s.Limits = true, true
		wait := first.Wait
		if g.chance(50) {
			reply("407", 0, wait, g.near(LimitR/2))
			wait = "asked:2"
		}
		if g.chance(30) {
			s.Off = true // with R off, silence is enough
			break
		}
		for range 8 {
			reply("103", 0, wait, time.Duration(500+g.IntN(600))*time.Millisecond)
			wait = ""
		}
		if g.chance(40) {
			reply("200", g.size(), "", g.gap())
		}
	case kind < 7: // an agreement in time ends S
		s.Setup, s.Limits = true, true
		if g.chance(70) { // and what was sent early leaves no clock behind
			g.add(Step{Who: "client", Op: "send", N: g.size(), Fin: g.chance(70)})
		}
		reply("200", 1+g.IntN(100), first.Wait, first.Gap)
		for range 6 {
			g.add(Step{Who: "far", Op: "send", N: g.size(), Gap: 900 * time.Millisecond})
		}
	case kind < 9:
		s.Crowd, s.Off, s.Link = 2+g.IntN(3), true, "plain"
		if g.chance(30) {
			reply("403", 0, first.Wait, first.Gap)
			break
		}
		reply("200", g.IntN(100), first.Wait, first.Gap)
		g.tunnel("answered")
		s.Limits = false
	case kind < 11:
		reply([]string{"403ps", "403hop"}[g.IntN(2)], []int{0, 40}[g.IntN(2)], first.Wait, first.Gap)
		g.add(Step{Who: "far", Op: "bodyend"})
	case kind < 12:
		s.Now = true
		if g.chance(60) {
			reply("200", g.size(), first.Wait, first.Gap)
			first = Step{Wait: "answered", Gap: g.gap()}
			g.add(Step{Who: "client", Op: "send", N: g.size()})
		}
		g.add(Step{Who: "proxy", Op: "signal", Wait: first.Wait, Gap: first.Gap})
	case kind < 14: // an admitted CONNECT outlives the signal
		wait := first.Wait
		if g.chance(40) {
			reply("407", 20, wait, g.gap())
			g.add(Step{Who: "far", Op: "rest"})
			wait = []string{"asked", "asked:2"}[g.IntN(2)]
		}
		g.add(Step{Who: "proxy", Op: "signal", Wait: wait, Gap: first.Gap})
		reply("200", g.size(), "asked", time.Duration(g.IntN(500))*time.Millisecond)
		g.tunnel("answered")
	case kind < 17: // one side takes nothing while the tunnel is cut
		s.Block, s.Limits, s.Off = true, true, g.chance(50)
		if g.chance(50) {
			s.Link = "plain"
		}
		reply("200", 0, first.Wait, first.Gap)
		sender, receiver := "far", "client"
		if g.chance(50) {
			sender, receiver = receiver, sender
		}
		g.add(Step{Who: receiver, Op: "pause", Wait: "answered"})
		n := 6<<20 + g.IntN(6<<20)
		if g.chance(40) {
			n = 1 + g.IntN(8<<10) // it all fits into the receiver's TCP
		}
		g.add(Step{Who: sender, Op: "send", N: n})
		if s.Off || g.chance(40) {
			g.add(Step{Who: sender, Op: "rst", Gap: time.Duration(20+g.IntN(80)) * time.Millisecond})
		}
	case kind < 20: // an end that was passed on, and then a cut
		reply("200", g.size(), first.Wait, first.Gap)
		sides := []string{"client", "far"}
		if g.chance(50) {
			slices.Reverse(sides)
		}
		g.add(Step{Who: sides[0], Op: "send", N: g.size(), Wait: "answered", Fin: true})
		g.add(Step{Who: sides[g.IntN(2)], Op: "rst", Gap: time.Duration(5+g.IntN(60)) * time.Millisecond})
		if g.chance(40) { // T cuts it
			g.s.Steps = g.s.Steps[:len(g.s.Steps)-1]
			s.Limits = true
		}
	case kind < 22: // room comes only after T has cut the tunnel
		s.Block, s.Limits, s.Link = true, true, "plain"
		reply("200", 0, first.Wait, first.Gap)
		sender, receiver := "far", "client"
		if g.chance(50) {
			sender, receiver = receiver, sender
		}
		g.add(Step{Who: receiver, Op: "pause", Wait: "answered"})
		g.add(Step{Who: sender, Op: "send", N: 6<<20 + g.IntN(6<<20)})
		g.add(Step{Who: receiver, Op: "resume", Wait: "blocked", Gap: LimitT + Hard + time.Duration(100+g.IntN(900))*time.Millisecond})
	case kind < 23: // S does not count from the connection
		s.Setup, s.Limits, s.Off = true, true, true
		s.Hold = time.Duration(1300+g.IntN(500)) * time.Millisecond
	case kind < 24: // nor from the 407
		s.Setup, s.Limits, s.Off = true, true, true
		reply("407", 0, first.Wait, time.Duration(1350+g.IntN(400))*time.Millisecond)
	case kind < 25:
		s.Now, s.Minus = true, true
		reply("200", g.size(), first.Wait, first.Gap)
		g.add(Step{Who: "client", Op: "send", N: g.size(), Wait: "answered"})
		g.add(Step{Who: "proxy", Op: "signal", Gap: g.gap()})
	case kind == 35: // more than the kernel and the product's 16 MiB can hold
		s.Block, s.Link = true, "plain"
		reply("200", 0, first.Wait, first.Gap)
		g.add(Step{Who: "client", Op: "pause", Wait: "answered"})
		g.add(Step{Who: "far", Op: "send", N: flood})
		g.add(Step{Who: "client", Op: "rst", Gap: 2200 * time.Millisecond})
	case kind == 34: // what is sent to a tunnel after T goes nowhere
		reply("200", g.size(), first.Wait, first.Gap)
		who := []string{"client", "far"}[g.IntN(2)]
		g.add(Step{Who: who, Op: "send", N: 1 + g.IntN(100), Wait: "answered", Gap: LimitT + Hard + time.Duration(100+g.IntN(400))*time.Millisecond})
	case kind >= 30: // a length that is no number counts, but not in a 2xx
		arg := []string{"103", "200", "403", "407"}[g.IntN(4)] + []string{"nope", "nope+"}[g.IntN(2)]
		reply(arg, 0, first.Wait, first.Gap)
		if arg[0] == '2' {
			g.tunnel("answered")
		}
	case kind < 26, kind >= 28: // the agreement is the commit, whatever follows it
		s.Link = "plain"
		reply("200", g.IntN(100), first.Wait, first.Gap)
		g.add(Step{Who: "far", Op: "rst", Gap: time.Duration(500+g.IntN(7500)) * time.Microsecond})
	case kind < 28: // what the proxy holds outlives the abort of its sender
		s.Block, s.Link = true, "plain"
		reply("200", 0, first.Wait, first.Gap)
		sender, receiver := "far", "client"
		if g.chance(50) {
			sender, receiver = receiver, sender
		}
		g.add(Step{Who: receiver, Op: "pause", Wait: "answered"})
		g.add(Step{Who: sender, Op: "send", N: 6<<20 + g.IntN(6<<20)})
		g.add(Step{Who: sender, Op: "rst", Wait: "blocked", Gap: g.gap()})
		g.add(Step{Who: receiver, Op: "resume", Gap: time.Duration(20+g.IntN(1000)) * time.Millisecond})
	}
	return s
}

// flood is what a proxy without a bound would take from a sender.
const flood = 48 << 20

func (g *generator) chance(percent int) bool { return g.IntN(100) < percent }

func (g *generator) gap() time.Duration {
	switch n := g.IntN(100); {
	case n < 25:
		return 0
	case n < 60:
		return time.Duration(g.IntN(900)) * time.Microsecond
	case n < 80:
		return time.Duration(1000+g.IntN(9000)) * time.Microsecond
	default:
		return time.Duration(20+g.IntN(130)) * time.Millisecond
	}
}

// near returns a gap that ends within 3 ms of a limit.
func (g *generator) near(limit time.Duration) time.Duration {
	return limit + time.Duration(g.IntN(6000)-3000)*time.Microsecond
}

func (g *generator) add(st Step) { g.s.Steps = append(g.s.Steps, st) }

func (g *generator) size() int {
	switch g.IntN(4) {
	case 0:
		return 1
	case 1:
		return 1 + g.IntN(16)
	case 2:
		return 1 + g.IntN(2000)
	}
	return 32<<10 + g.IntN(200<<10)
}

// before is what the client sends together with its CONNECT.
func (g *generator) before() {
	s := g.s
	s.Split = g.chance(10)
	if g.chance(30) {
		s.Early = 1 + g.IntN(600)
		if g.chance(60) {
			// Bytes that look like a request must not become one.
			s.UpText = "GET http://x{id}.test/trap HTTP/1.1\r\nHost: x{id}.test\r\n\r\n"
			s.Early = len(s.UpText) + 20
		}
	}
	if g.chance(8) {
		s.EndEarly, g.clientOver = true, true
	}
}

// client is one act of the client.
func (g *generator) client() {
	if g.clientDead {
		return
	}
	st := Step{Who: "client", Op: "send", N: g.size(), Gap: g.gap()}
	switch n := g.IntN(100); {
	case n < 15:
		st = Step{Who: "client", Op: "rst", Gap: st.Gap}
		g.clientDead, g.clientOver = true, true
	case g.clientOver:
		return
	case n < 40:
		st = Step{Who: "client", Op: "fin", Gap: st.Gap}
		g.clientOver = true
	case n < 55:
		st.Fin = true
		g.clientOver = true
	}
	g.add(st)
}

// target is one act of the far side in an open tunnel.
func (g *generator) target() {
	if g.farDead {
		return
	}
	st := Step{Who: "far", Op: "send", N: g.size(), Gap: g.gap()}
	switch n := g.IntN(100); {
	case n < 15:
		st = Step{Who: "far", Op: "rst", Gap: st.Gap}
		if g.s.Link != "plain" && g.chance(50) {
			st.Op = "barefin"
		}
		g.farDead, g.farOver = true, true
	case g.farOver:
		return
	case n < 35:
		st = Step{Who: "far", Op: "fin", Gap: st.Gap}
		g.farOver = true
	case n < 55:
		st.Fin = true
		g.farOver = true
	}
	g.add(st)
}

// upstream is the talk of the upstream proxy up to the final answer.
func (g *generator) upstream() {
	first := Step{Wait: "asked", Gap: g.gap()}
	next := func(st Step) {
		st.Wait, st.Gap = first.Wait, first.Gap
		first = Step{Gap: g.gap()}
		g.add(st)
	}
	if g.chance(15) {
		g.client()
	}
	for range g.IntN(3) {
		if g.chance(35) {
			next(Step{Who: "far", Op: "reply", Arg: []string{"103", "103", "103te"}[g.IntN(3)]})
			if g.chance(10) && !g.s.Off {
				first.Gap = g.near(LimitR)
			}
		}
	}
	if g.chance(12) {
		arg := []string{"407", "407", "407close"}[g.IntN(3)]
		n := []int{0, 20, 2000}[g.IntN(3)]
		next(Step{Who: "far", Op: "reply", Arg: arg, N: n})
		if n > 0 && g.chance(85) {
			next(Step{Who: "far", Op: "rest"})
		}
		if g.chance(15) {
			next(Step{Who: "far", Op: []string{"rst", "fin"}[g.IntN(2)]})
		}
		first = Step{Wait: "asked:2", Gap: g.gap()}
		if g.chance(25) {
			next(Step{Who: "far", Op: "reply", Arg: "407"})
			return
		}
	}
	if g.chance(10) && !g.s.Off {
		first.Gap = g.near(LimitR)
	}
	switch n := g.IntN(100); {
	case n < 66:
		arg := []string{"200", "200", "200", "200", "200cl", "200te", "200bad", "204"}[g.IntN(8)]
		st := Step{Who: "far", Op: "reply", Arg: arg}
		if g.chance(35) {
			st.N = g.size()
		}
		if g.chance(10) {
			st.Fin, g.farOver = true, true
		}
		next(st)
		g.tunnel("answered")
	case n < 80:
		g.refusal(next)
	case n < 88:
		next(Step{Who: "far", Op: "reply", Arg: []string{"101", "invalid", "10te", "10-103te", "103bad", "407bad", "403bad"}[g.IntN(7)]})
	case n < 95:
		next(Step{Who: "far", Op: []string{"rst", "fin"}[g.IntN(2)]})
	default: // silence
		if g.chance(60) {
			g.client()
		}
	}
}

func (g *generator) refusal(next func(Step)) {
	arg := []string{"403", "403close", "403te"}[g.IntN(3)]
	size := []int{0, 40, 3000}[g.IntN(3)]
	if arg != "403" {
		size = 0
	}
	next(Step{Who: "far", Op: "reply", Arg: arg, N: size})
	if g.chance(20) {
		g.client()
	}
	if size > 0 || arg != "403" {
		for range g.IntN(3) {
			next(Step{Who: "far", Op: "body", N: 1 + g.IntN(30)})
		}
		switch n := g.IntN(100); {
		case n < 60:
			next(Step{Who: "far", Op: "bodyend"})
		case n < 80:
			next(Step{Who: "far", Op: "rst"})
		case n < 90 && arg != "403close":
			next(Step{Who: "far", Op: "fin"})
		}
	}
	if g.chance(30) {
		g.client()
	}
}

// tunnel is what both sides do from the agreement on.
func (g *generator) tunnel(wait string) {
	from := len(g.s.Steps)
	if g.chance(25) {
		g.blocked(wait)
	} else if g.chance(8) && !g.s.Off && !(g.clientOver && g.farOver) {
		g.steady()
	} else {
		for range 1 + g.IntN(6) {
			if g.chance(50) {
				g.client()
			} else {
				g.target()
			}
			if n := len(g.s.Steps); n > from && g.chance(8) && !g.s.Off {
				g.s.Steps[n-1].Gap = g.near(LimitT)
			}
		}
	}
	// The far side needs its connection. The client can act at any time, and
	// often does so before it has the answer.
	for i := from; i < len(g.s.Steps); i++ {
		if st := &g.s.Steps[i]; st.Who == "far" {
			if st.Wait == "" {
				st.Wait = "connected"
			}
			break
		}
	}
	if from < len(g.s.Steps) && g.chance(65) && g.s.Steps[from].Wait == "" {
		g.s.Steps[from].Wait = wait
	}
}

// steady lets one side send a little now and then for longer than T, while the
// other one is silent. That must keep the tunnel open.
func (g *generator) steady() {
	who := "far"
	if g.farOver || g.chance(50) && !g.clientOver {
		who = "client"
	}
	for range 4 {
		g.add(Step{Who: who, Op: "send", N: 1 + g.IntN(100), Gap: LimitT/4 + time.Duration(g.Int64N(int64(LimitT/2)))})
	}
}

// blocked fills the buffers of a side that does not read. Then something
// happens to one of the two.
func (g *generator) blocked(wait string) {
	g.s.Block = true
	sender, receiver := "far", "client"
	if g.chance(40) && !g.clientOver {
		sender, receiver = receiver, sender
	} else if g.farOver {
		return
	}
	if receiver == "far" || g.s.Mode == "direct" {
		wait = "answered"
	}
	g.add(Step{Who: receiver, Op: "pause", Wait: wait, Gap: g.gap()})
	g.add(Step{Who: sender, Op: "send", N: 6<<20 + g.IntN(6<<20), Gap: g.gap()})
	act := Step{Who: sender, Op: "rst", Wait: "blocked", Gap: g.gap()}
	resume := Step{Who: receiver, Op: "resume", Gap: g.gap()}
	switch n := g.IntN(100); {
	case n < 40: // the abort comes while the proxy is stuck in a write
		g.add(act)
		if g.chance(65) {
			if g.chance(60) {
				// Long enough for the proxy to notice the abort first.
				resume.Gap = time.Duration(20+g.IntN(130)) * time.Millisecond
			}
			g.add(resume)
		} else {
			// Without R and T only the abort itself can end this.
			g.s.Off, g.s.Limits = true, true
		}
	case n < 52:
		act.Op = "fin"
		g.add(act)
		g.add(resume)
	case n < 65: // the other direction must go on
		over := &g.clientOver
		if receiver == "far" {
			over = &g.farOver
		}
		if !*over {
			g.add(Step{Who: receiver, Op: "send", N: 1 + g.IntN(5000), Wait: "blocked", Gap: g.gap()})
		}
		g.add(resume)
	case n < 75:
		act.Who = receiver
		g.add(act)
	default: // reverse traffic must not hide the blocked write
		over := g.clientOver
		if receiver == "far" {
			over = g.farOver
		}
		for i := range 7 {
			if over {
				break
			}
			st := Step{Who: receiver, Op: "send", N: 1 + g.IntN(100), Gap: 700 * time.Millisecond}
			if i == 0 {
				st.Wait = "blocked"
			}
			g.add(st)
		}
		g.s.Limits = !g.s.Off
		g.add(resume)
	}
}

// signal puts the signal to stop somewhere, and a new client behind it.
func (g *generator) signal() {
	at := g.IntN(len(g.s.Steps) + 1)
	st := Step{Who: "proxy", Op: "signal", Gap: g.gap()}
	steps := append([]Step(nil), g.s.Steps[:at]...)
	steps = append(steps, st)
	steps = append(steps, g.s.Steps[at:]...)
	if g.chance(50) {
		steps = append(steps, Step{Who: "client", Op: "late", Gap: Soft + 100*time.Millisecond})
	}
	g.s.Steps = steps
}
