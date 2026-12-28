package trace

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Verdicts of one demand and of a whole run.
const (
	Accepted  = "accepted"
	Rejected  = "rejected"
	Undecided = "undecided"
	Waiting   = "waiting" // the lab must watch longer to tell
	ToolError = "tool error"
)

// Finding is one demand of the rules that applied to a record.
type Finding struct {
	Rule    string        `json:"rule"`
	Verdict string        `json:"verdict"`
	Text    string        `json:"text"`
	At      time.Duration `json:"at,omitempty"`    // when the demand arose
	Clock   bool          `json:"clock,omitempty"` // a limit has to pass before it can be judged
	Watch   time.Duration `json:"-"`               // and yet most proxies need no longer than this
	Known   string        `json:"known,omitempty"` // the known difference that this may be
}

// timeline is a record sorted by meaning.
type timeline struct {
	sc        *Scenario
	now       time.Duration
	connect   time.Duration
	came      time.Duration // the CONNECT was sent, or a place was given back
	asks      []Event
	conns     map[string]time.Duration
	replies   []Event // reply, rest, body, bodyend, and the ends of the far side
	head      *Event
	heads     []Event
	send      map[string][]Event
	arr       map[string][]Event
	fin       map[string]time.Duration
	rst       map[string]time.Duration // by connection
	seenEnd   map[string]Event         // by connection, end or reset
	gone      map[string]time.Duration
	resumed   map[string]time.Duration // last resume, by connection
	paused    map[string]bool          // still not reading at the end
	pausedAt  map[string]time.Duration
	probes    []Event
	whole     *Event
	signal    time.Duration
	exit      time.Duration
	bad       []Event
	dialStart time.Duration // lower bound on the start of W
	full      time.Duration // the CONNECT was sent, but K others were served
	logs      []Event
	tcp       map[string]Event // by connection, at its reset
	took      []Event
	over      time.Duration // the process has ended after the exchange
}

func newTimeline(rec *Record, now time.Duration) *timeline {
	tl := &timeline{sc: rec.Scenario, now: now, conns: map[string]time.Duration{}, send: map[string][]Event{}, arr: map[string][]Event{},
		fin: map[string]time.Duration{}, rst: map[string]time.Duration{}, seenEnd: map[string]Event{}, gone: map[string]time.Duration{},
		resumed: map[string]time.Duration{}, paused: map[string]bool{}, pausedAt: map[string]time.Duration{}, tcp: map[string]Event{}}
	for _, e := range rec.Events {
		switch e.Kind {
		case EvConnect:
			tl.connect, tl.came = e.T, e.T
		case EvFree:
			tl.connect = e.T // what it asks for counts from here
		case EvConn:
			tl.conns[e.Conn] = e.T
			delete(tl.fin, "down") // that was on the connection before
		case EvAsk:
			tl.asks = append(tl.asks, e)
		case EvReply, EvRest, EvBody, EvBodyEnd:
			tl.replies = append(tl.replies, e)
		case EvInterim:
			tl.heads = append(tl.heads, e)
		case EvHead:
			tl.head = &e
			tl.heads = append(tl.heads, e)
		case EvSend:
			tl.send[e.Dir] = append(tl.send[e.Dir], e)
		case EvArr:
			tl.arr[e.Dir] = append(tl.arr[e.Dir], e)
		case EvFin:
			// An end on a connection that was replaced is not the tunnel's.
			if e.Dir == "up" || e.Conn == tl.far() {
				tl.fin[e.Dir] = e.T
			}
			if e.Dir == "down" {
				tl.replies = append(tl.replies, e)
			}
		case EvRst:
			tl.rst[e.Conn] = e.T
			if e.Conn != "c" {
				tl.replies = append(tl.replies, e)
			}
		case EvEnd, EvReset:
			tl.seenEnd[e.Conn] = e
		case EvGone:
			tl.gone[e.Conn] = e.T
		case EvPause:
			tl.paused[e.Conn], tl.pausedAt[e.Conn] = true, e.T
		case EvResume:
			tl.paused[e.Conn], tl.resumed[e.Conn] = false, e.T
		case EvProbe:
			tl.probes = append(tl.probes, e)
		case EvWhole:
			tl.whole = &e
		case EvSignal:
			tl.signal = e.T
		case EvExit:
			tl.exit = e.T
		case EvFull:
			tl.full = e.T
			tl.dialStart = e.T0
			if tl.dialStart == 0 {
				tl.dialStart = e.T
			}
		case EvLog:
			tl.logs = append(tl.logs, e)
		case EvTCP:
			tl.tcp[e.Conn] = e
		case EvTook:
			tl.took = append(tl.took, e)
		case EvOver:
			tl.over = e.T
		case EvBad:
			tl.bad = append(tl.bad, e)
		}
	}
	// Once the proxy has closed one of the sockets, the kernel's counters say nothing.
	tl.probes = slices.DeleteFunc(tl.probes, func(p Event) bool {
		for _, conn := range []string{"c", tl.far()} {
			if t := tl.gone[conn]; t != 0 && t <= p.T || tl.seenEnd[conn].Kind == EvReset && tl.seenEnd[conn].T <= p.T {
				return true
			}
		}
		return false
	})
	return tl
}

func (tl *timeline) open() bool { return tl.head != nil && tl.head.Num/100 == 2 }

// far is the connection that carries the tunnel or the last CONNECT.
func (tl *timeline) far() string {
	name := ""
	for c := range tl.conns {
		name = max(name, c)
	}
	return name
}

// receiver and sender are the connections at the two ends of a direction.
func (tl *timeline) receiver(dir string) string {
	if dir == "up" {
		return tl.far()
	}
	return "c"
}

func (tl *timeline) sender(dir string) string {
	if dir == "up" {
		return "c"
	}
	return tl.far()
}

func earliest(list ...time.Duration) time.Duration {
	var out time.Duration
	for _, t := range list {
		if t != 0 && (out == 0 || t < out) {
			out = t
		}
	}
	return out
}

// release is the first moment that ends the duties of an open tunnel. The
// close itself is one: whether the proxy may close is for the model to say.
func (tl *timeline) release() time.Duration {
	list := []time.Duration{tl.exit, tl.gone["c"], tl.gone[tl.far()], tl.aborted()}
	if tl.signal != 0 {
		list = append(list, tl.signal+tl.sc.drain()-Soft)
	}
	return earliest(append(list, tl.closing(), tl.overT())...)
}

// overT is the first moment at which T can have ended the open tunnel, 0 if there
// is none. A proxy that waits for F after it shows nothing until then.
func (tl *timeline) overT() time.Duration {
	if tl.sc.Off || !tl.open() {
		return 0
	}
	var over time.Duration
	// ends takes a gap in which nothing moved, unless later bytes prove that the
	// tunnel lived on: those of dir beyond off.
	ends := func(from, to time.Duration, beyond map[string]int64) {
		if to-from < LimitT-Soft {
			return
		}
		for dir, off := range beyond {
			if slices.ContainsFunc(tl.arr[dir], func(a Event) bool { return a.T >= to && a.Off > off }) {
				return
			}
		}
		over = earliest(over, from+LimitT-Soft)
	}
	moves := []time.Duration{tl.now}
	for _, dir := range []string{"up", "down"} {
		for _, e := range append(slices.Clone(tl.send[dir]), tl.arr[dir]...) {
			moves = append(moves, e.T, e.T0)
		}
	}
	for _, t := range tl.resumed {
		moves = append(moves, t)
	}
	slices.Sort(moves)
	last := tl.head.T
	for _, t := range moves {
		if t <= last {
			continue
		}
		sent := map[string]int64{"up": 0, "down": 0}
		for _, dir := range []string{"up", "down"} {
			for _, s := range tl.send[dir] {
				if s.T < t {
					sent[dir] = s.Off
				}
			}
		}
		ends(last, t, sent)
		last = t
	}
	for _, dir := range []string{"up", "down"} {
		var from time.Duration
		var passed int64
		for _, p := range append(slices.Clone(tl.probes), Event{T: tl.now, Dir: dir}) {
			if p.Dir != dir {
				continue
			}
			if from != 0 && (p.Num > passed || p.Off <= p.Num) {
				ends(from, p.T, map[string]int64{dir: passed})
				from = 0
			}
			if from == 0 && p.Off > p.Num {
				from, passed = p.T, p.Num
			}
		}
		// Without probes, as over TLS, only the receiver that does not read shows
		// that a write may be blocked. What was sent after T and still arrives, in
		// either direction, proves that T has not ended the tunnel.
		to := tl.receiver(dir)
		if to == "" || tl.pausedAt[to] == 0 || slices.ContainsFunc(tl.probes, func(p Event) bool { return p.Dir == dir }) {
			continue
		}
		until := tl.now
		if t := tl.resumed[to]; t > tl.pausedAt[to] {
			until = t
		}
		var got int64
		for _, a := range tl.arr[dir] {
			if a.T < until {
				got = a.Off
			}
		}
		i := slices.IndexFunc(tl.send[dir], func(s Event) bool { return s.Off > got })
		if i < 0 {
			continue
		}
		first := max(tl.pausedAt[to], cmp.Or(tl.send[dir][i].T0, tl.send[dir][i].T))
		late := map[string]int64{"up": 0, "down": 0}
		for d := range late {
			for _, s := range tl.send[d] {
				if s.T < first+LimitT+Hard {
					late[d] = s.Off
				}
			}
		}
		ends(first, until, late)
	}
	return over
}

// closing is the first sign that the proxy has closed a connection of the
// tunnel: a reset, or an end that is not the end of the other side.
func (tl *timeline) closing() time.Duration {
	var out time.Duration
	for conn, e := range tl.seenEnd {
		dir := "up"
		if conn == "c" {
			dir = "down"
		} else if conn != tl.far() {
			continue
		}
		if fin := tl.fin[dir]; e.Kind == EvReset || fin == 0 || fin > e.T {
			out = earliest(out, e.T)
		}
	}
	return out
}

// demand judges "from base on, at once". got is the time at which it was met,
// or 0. until is the time of a release, or 0.
func (tl *timeline) demand(rule, text string, base, got, until time.Duration, slack time.Duration) Finding {
	f := Finding{Rule: rule, Text: text, At: base}
	switch {
	case got != 0 && got <= base+Soft+slack:
		f.Verdict = Accepted
	case until != 0 && until <= base+Soft && (got == 0 || got > until):
		f.Verdict = Accepted // released before it could be judged
	case got != 0 && got <= base+Hard+slack:
		f.Verdict = Undecided
	case got != 0:
		f.Verdict = Rejected
		f.Text += fmt.Sprintf(", but it came %v late", (got - base).Round(time.Millisecond))
	case until != 0 && until <= base+Hard+slack:
		f.Verdict = Undecided
	case until != 0 || tl.now > base+Hard+slack:
		f.Verdict = Rejected
		f.Text += ", but it never came"
	default:
		f.Verdict = Waiting
	}
	return f
}

// Limits judges everything that must happen in the end, and the limits that
// only a clock shows. now is how long the record has been watched.
func Limits(rec *Record, now, limitF time.Duration) []Finding {
	tl := newTimeline(rec, now)
	var out []Finding
	add := func(f Finding) { out = append(out, f) }
	for _, e := range tl.bad {
		rule := "TUNNEL-11"
		switch {
		case e.Conn == "log":
			rule = "TUNNEL-20"
		case strings.Contains(e.Text, "older than"):
			rule = "TUNNEL-4"
		case strings.Contains(e.Text, "after the signal"):
			rule = "TUNNEL-17"
		case strings.Contains(e.Text, "did not make"):
			rule = "TUNNEL-8"
		case e.Conn == "c" && e.Dir == "":
			rule = "TUNNEL-9"
		}
		add(Finding{Rule: rule, Verdict: Rejected, At: e.T, Text: fmt.Sprintf("a byte that does not belong there at %d: %.80q", e.Off, e.Text)})
	}
	if tl.sc.Full {
		return append(out, tl.fullListener(limitF)...)
	}
	if tl.full != 0 {
		out = append(out, tl.crowd()...)
	}
	if tl.connect == 0 {
		return out
	}
	out = append(out, tl.answer()...)
	out = append(out, tl.fields()...)
	if tl.head != nil && !tl.open() {
		out = append(out, tl.refusal(limitF)...)
	}
	if tl.open() {
		for _, dir := range []string{"up", "down"} {
			out = append(out, tl.delivery(dir)...)
			out = append(out, tl.lateRoom(dir)...)
		}
		out = append(out, tl.idle(limitF)...)
	}
	out = append(out, tl.aborts(limitF)...)
	out = append(out, tl.lost(limitF)...)
	out = append(out, tl.log()...)
	if tl.signal != 0 {
		f := tl.demand("TUNNEL-17", "D after the signal the process has ended", tl.signal+tl.sc.drain(), tl.exit, 0, 0)
		f.Clock = true
		add(f)
	}
	var most Event
	for _, p := range tl.probes {
		if p.Off-p.Num > most.Off-most.Num {
			most = p
		}
	}
	if held := most.Off - most.Num; held > productB {
		f := Finding{Rule: "TUNNEL-13", Verdict: Undecided, At: most.T,
			Text: fmt.Sprintf("the proxy holds %d bytes for one direction, and the product's own limit is 16 MiB (lab/spec/DIFFERENCES.md)", held)}
		if held > productB+kernelB {
			f.Verdict = Rejected
		}
		add(f)
	}
	return out
}

// The rule leaves the value of B free. The product has promised at most 16 MiB of
// growth under a stalled reader. The kernel can hold about 10 MiB more on the two
// connections. So only what is clearly above both is a fault.
const (
	productB = 16 << 20
	kernelB  = 12 << 20
)

// answer: every CONNECT is decided, and a cause leads to an answer at once
// (TUNNEL-1 to 7).
func (tl *timeline) answer() []Finding {
	var got time.Duration
	if tl.head != nil {
		got = tl.head.T
	}
	until := earliest(tl.rst["c"], tl.exit)
	if tl.signal != 0 {
		// The signal ends nothing that was admitted before it.
		if first := tl.conns["f1"]; first != 0 && first < tl.signal || tl.connect+Soft < tl.signal {
			until = earliest(until, tl.signal+tl.sc.drain()-Soft)
		} else {
			until = earliest(until, tl.signal)
		}
	}
	base := func(t time.Duration) time.Duration { return max(t, tl.resumed["c"]) }
	if tl.paused["c"] {
		until = earliest(until, tl.pausedAt["c"])
	}
	one := func(rule, text string, due time.Duration, clock bool) []Finding {
		f := tl.demand(rule, text, base(due), got, until, 0)
		f.Clock = clock && f.Verdict == Waiting
		return []Finding{f}
	}
	early := func(rule, name string, due time.Duration) []Finding {
		if got != 0 && got < due-Soft && parseHead(tl.head.Text).proxyStatus().cause == name {
			return []Finding{{Rule: rule, Verdict: Rejected, At: got, Text: fmt.Sprintf("%s was given as the cause %v before its limit", name, (due - got).Round(time.Millisecond))}}
		}
		return nil
	}
	setup := func(settled time.Duration) []Finding {
		due := tl.connect + LimitS
		if !tl.sc.Setup || settled != 0 && settled < due {
			return nil
		}
		return append(one("TUNNEL-6", "a set-up without an outcome ends with a 504 after S", due, true),
			early("TUNNEL-6", "http_response_timeout", due)...)
	}
	switch tl.sc.Request {
	case "good", "zero":
	case "host":
		return one("TUNNEL-1", "a CONNECT without a valid host and port is refused", tl.connect, false)
	case "port":
		return one("TUNNEL-3", "a CONNECT to a port outside the list is refused", tl.connect, false)
	default:
		return one("TUNNEL-2", "a CONNECT that declares content is refused", tl.connect, false)
	}
	switch tl.sc.Far {
	case "nxdomain":
		// A negative DNS answer can take the whole dial budget. Its
		// arrival at the proxy is not observable at the client.
		return append(one("TUNNEL-6", "the name lookup ends by C", tl.connect+LimitC, false), early("TUNNEL-6", "dns_timeout", tl.connect+LimitC)...)
	case "refuse", "badcert", "nottls", "alert":
		return one("TUNNEL-6", "a far side that cannot be reached leads to a refusal at once", tl.connect, false)
	case "ignore", "hang":
		return append(one("TUNNEL-6", "a connection attempt that hangs is given up after C", tl.connect+LimitC, true),
			early("TUNNEL-6", "connection_timeout", tl.connect+LimitC)...)
	}
	if tl.sc.Mode == "direct" {
		return one("TUNNEL-4", "a target that accepts leads to a 2xx at once", tl.connect, false)
	}
	if len(tl.asks) == 0 {
		return one("TUNNEL-4", "the CONNECT goes to the upstream proxy or is refused", tl.connect, false)
	}
	// The answer to the last CONNECT decides. An ask that comes late still
	// proves that the exchange went on.
	ask := tl.asks[len(tl.asks)-1]
	state, last, rested := "", ask.T, false
	for _, e := range tl.replies {
		if e.Conn != ask.Conn || e.T < ask.T {
			continue
		}
		if state != "" && state != "interim" && !(state == "challenge" && !rested) {
			break
		}
		last = e.T
		switch e.Kind {
		case EvReply:
			state = classOf(e.Text)
		case EvRest:
			rested = true
		case EvFin, EvRst:
			state = "lost"
		}
	}
	if state != "" && state != "interim" && !(state == "challenge" && len(tl.asks) == 1) {
		if out := setup(last); out != nil {
			return out // whichever of the two came first is right
		}
	}
	if e, ok := tl.committed(); ok && !tl.sc.Setup && tl.signal == 0 && tl.head != nil && tl.head.T > e.T && !tl.open() {
		return []Finding{{Rule: "TUNNEL-4", Verdict: Rejected, At: tl.head.T,
			Text: "the proxy had read the agreement before the far side aborted, and the client gets a refusal"}}
	}
	switch state {
	case "agreement":
		// The loss of the far side before the commit leads to a refusal, which is an answer too.
		return one("TUNNEL-4", "an agreement leads to a 2xx at once", last, false)
	case "refusal":
		if tl.seenEnd["c"].T != 0 && tl.cutShort(ask.Conn, last) {
			return nil // given up before anything was passed on (TUNNEL-9)
		}
		return one("TUNNEL-6", "the upstream's refusal is passed on at once", last, false)
	case "unusable":
		return one("TUNNEL-6", "an unusable answer leads to a 502 at once", last, false)
	case "lost":
		return one("TUNNEL-6", "a lost connection leads to a 502 at once", last, false)
	case "challenge":
		if rested {
			return one("TUNNEL-7", "a challenge leads to a second CONNECT", last, false)
		}
	}
	if tl.sc.Off || tl.sc.Setup && last+LimitR > tl.connect+LimitS {
		return setup(0)
	}
	out := one("TUNNEL-6", "silence of the upstream proxy leads to a 504 after R", last+LimitR, true)
	// A byte that lay in the proxy's TCP for a moment only may be missed.
	if got > last+Soft {
		out = append(out, early("TUNNEL-6", "connection_read_timeout", last+LimitR)...)
	} else if got != 0 && len(tl.replies) == 0 {
		out = append(out, early("TUNNEL-6", "connection_read_timeout", tl.connect+LimitR)...)
	}
	return out
}

// committed returns the abort of the far side, if the proxy had read an agreement
// before it. The kernel tells: nothing was left at the proxy's socket.
func (tl *timeline) committed() (Event, bool) {
	if a := tl.lastReply(); len(a) > 1 && classOf(a[0].Text) == "agreement" && a[1].Kind == EvRst && a[1].Text == "read" {
		return a[1], true
	}
	return Event{}, false
}

// fields checks what the header sections say, apart from the status.
func (tl *timeline) fields() []Finding {
	var out []Finding
	bad := func(rule, text string, at time.Duration) {
		out = append(out, Finding{Rule: rule, Verdict: Rejected, Text: text, At: at})
	}
	for _, e := range tl.heads {
		h := parseHead(e.Text)
		for _, name := range []string{"Proxy-Authenticate", "Proxy-Authentication-Info"} {
			if len(h.fields.Values(name)) != 0 {
				bad("TUNNEL-7", "the client gets the upstream's "+name, e.T)
			}
		}
		if h.status/100 == 2 && (len(h.fields.Values("Content-Length")) != 0 || len(h.fields.Values("Transfer-Encoding")) != 0) {
			bad("TUNNEL-4", "the 2xx has a field that declares content", e.T)
		}
		if h.status >= 300 {
			out = append(out, tl.origin(h, e.T)...)
		}
	}
	for i, a := range tl.asks {
		if !strings.Contains(a.Text, " token ") {
			bad("TUNNEL-7", fmt.Sprintf("CONNECT number %d carries no token", i+1), a.T)
		}
	}
	if len(tl.asks) > 1 && strings.Contains(tl.asks[1].Text, " token ") {
		_, a, _ := strings.Cut(tl.asks[0].Text, " token ")
		_, b, _ := strings.Cut(tl.asks[1].Text, " token ")
		if a == b {
			bad("TUNNEL-7", "the second CONNECT carries the token of the first", tl.asks[1].T)
		}
	}
	return out
}

func (tl *timeline) classes() []string {
	var out []string
	for _, e := range tl.replies {
		if e.Kind == EvReply {
			out = append(out, classOf(e.Text))
		}
	}
	return out
}

// lastReply returns the last reply of the far side and what follows it on the same
// connection. What happens to the connection of an earlier 407 does not belong to it.
func (tl *timeline) lastReply() []Event {
	var out []Event
	for _, e := range tl.replies {
		if e.Kind == EvReply {
			out = []Event{e}
		} else if len(out) > 0 && e.Conn == out[0].Conn {
			out = append(out, e)
		}
	}
	return out
}

// cutShort reports whether the upstream ended or aborted before the end of its
// refusal, and before the proxy had to have passed it on.
func (tl *timeline) cutShort(conn string, since time.Duration) bool {
	for _, e := range tl.replies {
		if e.Conn != conn || e.T < since || e.T > since+Soft {
			continue
		}
		switch e.Kind {
		case EvBodyEnd:
			return false
		case EvFin, EvRst:
			return true
		}
	}
	return false
}

// refusal: it arrives whole or cut, and then the connection ends (TUNNEL-8, 9).
func (tl *timeline) refusal(limitF time.Duration) []Finding {
	if tl.paused["c"] {
		return nil
	}
	remote := tl.head.Num == 403 && len(tl.classes()) > 0 && tl.classes()[len(tl.classes())-1] == "refusal"
	base := max(tl.head.T, tl.resumed["c"])
	until := earliest(tl.rst["c"], tl.exit)
	if tl.signal != 0 {
		until = earliest(until, tl.signal+tl.sc.drain()-Soft)
	}
	end := tl.seenEnd["c"].T
	var out []Finding
	if remote {
		var last, done, cut time.Duration
		for _, e := range tl.lastReply() {
			switch {
			case done != 0:
			case e.Kind == EvBodyEnd:
				done = e.T
			case (e.Kind == EvFin || e.Kind == EvRst) && cut == 0:
				cut = e.T
			case cut == 0:
				last = e.T
			}
		}
		switch {
		case cut != 0 && done == 0:
			return append(out, tl.demand("TUNNEL-9", "a refusal that the upstream cut ends visibly cut at once", max(base, cut), end, until, 0))
		case done == 0:
			if tl.sc.Off {
				return nil
			}
			f := tl.demand("TUNNEL-9", "a refusal that stalls for R ends visibly cut", max(base, last+LimitR), end, until, 0)
			f.Clock = f.Verdict == Waiting
			return append(out, f)
		}
		base = max(base, done)
	}
	var whole time.Duration
	if tl.whole != nil {
		whole = tl.whole.T
	}
	f := tl.demand("TUNNEL-9", "the whole refusal reaches the client", base, whole, until, 0)
	out = append(out, f)
	if remote && whole != 0 {
		var sent int64
		for _, e := range tl.lastReply() {
			if e.Kind == EvBody {
				sent = e.Off
			}
		}
		if tl.whole.Off != sent {
			out = append(out, Finding{Rule: "TUNNEL-9", Verdict: Rejected, At: whole,
				Text: fmt.Sprintf("the refusal looks complete with %d bytes of content, and the upstream sent %d", tl.whole.Off, sent)})
		}
	}
	if whole == 0 {
		return out
	}
	out = append(out, tl.demand("TUNNEL-8", "the proxy ends its sending after a refusal without waiting for the client", max(whole, base), end, until, 0))
	over := whole + limitF
	clock := true
	if t := tl.fin["up"]; t != 0 && t < over {
		over, clock = max(whole, t), false
	}
	if t := tl.gone["c"]; clock && t != 0 && t < over-Soft && (until == 0 || t < until) {
		f := Finding{Rule: "TUNNEL-8", Verdict: Rejected, At: t,
			Text: fmt.Sprintf("the final drain of the client ends %v after the refusal, although the client is still there", (t - whole).Round(100*time.Millisecond))}
		if t >= whole+shortF {
			f.Known = "final-drain" // it is short, but there is one
		}
		out = append(out, f)
	}
	f = tl.demand("TUNNEL-8", "the connection is closed when the final drain is over", over, tl.gone["c"], until, 0)
	f.Clock = clock && f.Verdict == Waiting
	return append(out, f)
}

// delivery: the proxy passes on bytes and ends while the receiver reads (TUNNEL-12, 14).
func (tl *timeline) delivery(dir string) []Finding {
	to := tl.receiver(dir)
	if to == "" || tl.paused[to] {
		return nil
	}
	open := max(tl.head.T, tl.resumed[to])
	until := tl.release()
	if dir == "up" && tl.sc.Link == "tls12" {
		until = earliest(until, tl.fin["down"])
	}
	var out []Finding
	arrived := func(off int64) time.Duration {
		for _, a := range tl.arr[dir] {
			if a.Off >= off {
				return a.T
			}
		}
		return 0
	}
	var worst *Finding
	var total int64
	var last time.Duration
	for _, s := range tl.send[dir] {
		sent := max(s.T, s.T0)
		slack := time.Duration(s.Off-total) * time.Second / (32 << 20)
		if tl.resumed[to] != 0 {
			slack = time.Duration(s.Off) * time.Second / (32 << 20)
		}
		total, last = s.Off, sent
		text, got := fmt.Sprintf("byte %d %s is passed on while its receiver reads", s.Off, dir), arrived(s.Off)
		// Only what the proxy has received can be late. A byte that lies in its TCP
		// must be received some time.
		base, shown := max(sent, open), false
		if t := tl.taken(dir, s.Off, "read"); t != 0 {
			base, shown = max(t, open), true
		} else if t := tl.taken(dir, s.Off, "arrived"); t != 0 && got == 0 {
			base, shown = max(t, open), true
			text += ", for it lies in the proxy's TCP"
		}
		f := tl.demand("TUNNEL-12", text, base, got, until, slack)
		// The proxy has met TUNNEL-12 once its TCP accepts the byte.
		// Keep watching a pending read for the content and count checks.
		// Only replace a late or missing read with earlier kernel evidence.
		if f.Verdict == Rejected || f.Verdict == Undecided {
			for _, p := range tl.probes {
				if until != 0 && p.T > until {
					break // the duty had already ended
				}
				if p.Dir == dir && p.Num >= s.Off {
					f = tl.demand("TUNNEL-12", text, base, earliest(got, p.T), until, slack)
					break
				}
			}
		}
		if f.Verdict == Rejected && !shown {
			f.Verdict = Undecided
			f.Text += ", and nothing shows when the proxy had it"
		}
		if worst == nil || rank(f.Verdict) > rank(worst.Verdict) {
			worst = &f
		}
	}
	if worst != nil {
		out = append(out, *worst)
	}
	end, ended := tl.fin[dir]
	if !ended || dir == "up" && tl.sc.Link == "tls12" {
		return out
	}
	base := max(end, open, last)
	if total > 0 {
		// TUNNEL-14 is undecidable until the receiver has read all
		// preceding bytes. A probe cannot stand in for that read or a FIN.
		t := arrived(total)
		if t == 0 {
			return out
		}
		base = max(base, t)
	}
	out = append(out, tl.demand("TUNNEL-14", "the end of sending "+dir+" is passed on", base, tl.seenEnd[to].T, until, 0))
	other := map[string]string{"up": "down", "down": "up"}[dir]
	if a, b := tl.seenEnd[to], tl.seenEnd[tl.receiver(other)]; dir == "up" && a.Kind == EvEnd && b.Kind == EvEnd && tl.fin[other] != 0 {
		until := earliest(tl.exit, tl.rst["c"], tl.rst[tl.far()])
		for _, c := range []string{"c", tl.far()} {
			out = append(out, tl.demand("TUNNEL-14", "both ends are passed on, so connection "+c+" is closed", max(a.T, b.T), tl.gone[c], until, 0))
		}
	}
	return out
}

// taken returns when the proxy's TCP, or the proxy itself, surely had a byte.
func (tl *timeline) taken(dir string, off int64, how string) time.Duration {
	var first time.Duration
	for _, e := range tl.took {
		if e.Dir == dir && e.Off >= off && e.Text == how {
			first = e.T
			break
		}
	}
	if how == "read" {
		for _, p := range tl.probes {
			if p.Dir == dir && p.Off >= off {
				return earliest(first, p.T)
			}
		}
	}
	return first
}

func rank(v string) int {
	switch v {
	case Rejected:
		return 3
	case Undecided:
		return 2
	case Waiting:
		return 1
	}
	return 0
}

// idle: T ends silence and a blocked write (TUNNEL-16).
func (tl *timeline) idle(limitF time.Duration) []Finding {
	if tl.sc.Off {
		return nil
	}
	closed := earliest(tl.gone["c"], tl.gone[tl.far()], tl.closing())
	until := earliest(tl.exit, tl.rst["c"], tl.rst[tl.far()])
	last := tl.head.T
	for _, dir := range []string{"up", "down"} {
		for _, e := range append(append([]Event(nil), tl.send[dir]...), tl.arr[dir]...) {
			if closed == 0 || e.T < closed { // what comes later moves nothing in the proxy
				last = max(last, e.T, e.T0)
			}
		}
	}
	for _, t := range tl.resumed {
		if closed == 0 || t < closed {
			last = max(last, t)
		}
	}
	// A proxy that cannot ask its TCP for acknowledgements resets F after T.
	f := tl.demand("TUNNEL-16", "a silent tunnel is closed after T, and F later at the latest", last+LimitT+limitF, closed, until, 0)
	f.Clock = true
	out := append(tl.passedAfterT(), f)
	if cut := last + LimitT; closed != 0 && until == 0 && closed >= cut-Soft {
		for _, conn := range []string{"c", tl.far()} {
			f := tl.demand("TUNNEL-16", "after T the connection "+conn+" is closed too, F later at the latest", max(cut, closed)+limitF, earliest(tl.gone[conn], tl.seenEnd[conn].T), 0, 0)
			f.Clock = true
			if !tl.paused[conn] {
				f.Watch = max(cut, closed) + Soft
			}
			out = append(out, f)
		}
	}
	for _, dir := range []string{"up", "down"} {
		// The longest time in which the proxy held something and passed on nothing.
		var start, end, from time.Duration
		passed := int64(-1)
		over := func(t time.Duration) {
			if from != 0 && t-from > end-start {
				start, end = from, t
			}
		}
		for _, p := range tl.probes {
			if p.Dir != dir {
				continue
			}
			if p.Off > p.Num && p.Num <= passed {
				continue
			}
			over(p.T)
			from, passed = 0, -1
			if p.Off > p.Num {
				from, passed = p.T, p.Num
			}
		}
		over(earliest(closed, until, tl.now))
		if start == 0 {
			continue
		}
		f := tl.demand("TUNNEL-16", "a write "+dir+" that is blocked for T closes the tunnel, F later at the latest", start+LimitT+limitF, closed, until, 0)
		if end != earliest(closed, until, tl.now) { // the receiver made room again
			if end > start+LimitT+Hard {
				out = append(out, Finding{Rule: "TUNNEL-16", Verdict: Rejected, At: end,
					Text: fmt.Sprintf("a write %s was blocked for %v, and then the proxy passes on what it held", dir, (end - start).Round(time.Millisecond))})
			}
			continue
		}
		f.Clock = true
		out = append(out, f)
	}
	return out
}

// passedAfterT: what is sent to a tunnel that was silent for T goes nowhere.
func (tl *timeline) passedAfterT() []Finding {
	moves := []time.Duration{tl.head.T}
	for _, dir := range []string{"up", "down"} {
		for _, e := range append(slices.Clone(tl.send[dir]), tl.arr[dir]...) {
			moves = append(moves, e.T, e.T0)
		}
	}
	for _, e := range tl.probes {
		moves = append(moves, e.T)
	}
	for _, t := range tl.resumed {
		moves = append(moves, t)
	}
	for _, dir := range []string{"up", "down"} {
		var from int64
		for _, s := range tl.send[dir] {
			var before time.Duration
			for _, t := range moves {
				if t < s.T {
					before = max(before, t)
				}
			}
			came := slices.IndexFunc(tl.arr[dir], func(a Event) bool { return a.Off > from })
			from = s.Off
			// The clock starts at the commit. Before the client has the 200, the last
			// move may be older: a byte that it sent together with its CONNECT.
			if gap := s.T - before; s.T > tl.head.T && came >= 0 && gap > LimitT+Hard {
				return []Finding{{Rule: "TUNNEL-16", Verdict: Rejected, At: tl.arr[dir][came].T,
					Text: fmt.Sprintf("the tunnel was silent for %v, and a byte %s that was sent then still goes through", gap.Round(time.Millisecond), dir)}}
			}
		}
	}
	return nil
}

// stuck says how many bytes of a direction the proxy had passed on when T cut the
// tunnel, or when its receiver had stopped for good. ok is false if the lab cannot
// tell, or if nothing was held then. cut is the moment from which on no byte more
// may be passed on.
func (tl *timeline) stuck(dir string) (passed int64, cut time.Duration, ok bool) {
	to := tl.receiver(dir)
	paused, resumed := tl.pausedAt[to], tl.resumed[to]
	if paused == 0 || tl.signal != 0 {
		return 0, 0, false
	}
	var from, start time.Duration
	held := false
	for _, p := range tl.probes {
		if p.Dir != dir {
			continue
		}
		if !tl.sc.Off && held && tl.head.T < from && p.T >= from+LimitT+Soft && (resumed < paused || resumed >= from+LimitT+Soft) {
			break // T has passed since the last byte
		}
		if p.Num != passed || !held {
			from = p.T
		}
		passed, held = p.Num, p.Off > p.Num
		start = from
	}
	abort, closing := tl.aborted(), tl.closing()
	switch {
	case !held:
		return 0, 0, false
	case resumed < paused && (abort == 0 || closing != 0 && closing < abort): // an abort ends the probes
		return passed, 0, true
	case !tl.sc.Off && resumed >= start+LimitT+Soft && !(abort != 0 && abort < start+LimitT+Soft):
		return passed, start + LimitT + Soft, true
	}
	return 0, 0, false
}

// aborted is the first abort of a side of the tunnel. The connection of an earlier
// 407 is no side of it.
func (tl *timeline) aborted() time.Duration { return earliest(tl.rst["c"], tl.rst[tl.far()]) }

// lateRoom: T discards what found no room, and room that comes later changes
// nothing (TUNNEL-16).
func (tl *timeline) lateRoom(dir string) []Finding {
	passed, cut, ok := tl.stuck(dir)
	if !ok || cut == 0 {
		return nil
	}
	for _, a := range tl.arr[dir] {
		if a.Off > passed {
			return []Finding{{Rule: "TUNNEL-16", Verdict: Rejected, At: a.T, Text: fmt.Sprintf(
				"T has passed %v ago with %d bytes %s passed on, and byte %d arrives when room comes", (a.T - cut + Soft).Round(time.Millisecond), passed, dir, a.Off)}}
		}
	}
	return nil
}

// aborts: the abort of one side ends the exchange, after an attempt to deliver
// what the proxy holds (TUNNEL-15).
func (tl *timeline) aborts(limitF time.Duration) []Finding {
	var out []Finding
	far := tl.far()
	client, lost := tl.rst["c"], tl.rst[far]
	if client != 0 {
		for name := range tl.conns {
			if tl.kept(name) || tl.rst[name] != 0 {
				continue
			}
			base, text, tunnel := client, "the client's abort ends the connection to the far side", tl.committing(name)
			if tunnel { // a proxy that cannot ask its TCP for acknowledgements waits for F
				base += limitF
				text += ", F later at the latest"
			} else {
				base = max(base, tl.resumed[name], tl.conns[name])
			}
			f := tl.demand("TUNNEL-15", text, base, earliest(tl.gone[name], tl.seenEnd[name].T), tl.exit, tl.backlog("up"))
			if f.Clock = tunnel; tunnel && !tl.paused[name] {
				f.Watch = client + Soft
			}
			out = append(out, f)
		}
		for _, a := range tl.asks {
			if a.T > client+Hard {
				out = append(out, Finding{Rule: "TUNNEL-15", Verdict: Rejected, At: a.T, Text: "a CONNECT goes out after the client's abort"})
			}
		}
	}
	if lost != 0 && client == 0 && tl.open() {
		f := tl.demand("TUNNEL-15", "the far side's abort ends the client's connection, F later at the latest", lost+limitF,
			earliest(tl.gone["c"], tl.seenEnd["c"].T), tl.exit, tl.backlog("down"))
		if f.Clock = true; !tl.paused["c"] {
			f.Watch = max(lost, tl.head.T) + Soft
		}
		out = append(out, f)
	}
	for _, dir := range []string{"up", "down"} {
		out = append(out, tl.outstanding(dir, limitF)...)
	}
	return out
}

// committing reports whether the tunnel over this connection may be open. The
// client may have left before it read the 2xx.
func (tl *timeline) committing(conn string) bool {
	if conn != tl.far() {
		return false
	}
	if tl.sc.Mode == "direct" {
		return true
	}
	last := ""
	for _, e := range tl.replies {
		if e.Kind == EvReply && e.Conn == conn {
			last = classOf(e.Text)
		}
	}
	return last == "agreement"
}

func (tl *timeline) backlog(dir string) time.Duration {
	var n int64
	for _, s := range tl.send[dir] {
		n = max(n, s.Off)
	}
	return time.Duration(n) * time.Second / (32 << 20)
}

// outstanding: what the proxy had received from a side before its abort
// arrives at the other one, if that one reads in time.
func (tl *timeline) outstanding(dir string, limitF time.Duration) []Finding {
	from, to := tl.sender(dir), tl.receiver(dir)
	abort := tl.rst[from]
	if abort == 0 || !tl.open() || tl.paused[to] || tl.rst[to] != 0 {
		return nil
	}
	var last *Event
	for i, p := range tl.probes {
		if p.Dir == dir && p.T < abort {
			last = &tl.probes[i]
		}
	}
	if last == nil || last.Off == 0 {
		return nil
	}
	if over := tl.overT(); over != 0 && over < abort {
		return nil // T may have cut the tunnel before
	}
	resumed := max(tl.resumed[to], abort)
	if resumed > abort+limitF-Hard {
		return nil // F may be over
	}
	if tl.signal != 0 && resumed > tl.signal+tl.sc.drain()-Hard {
		return nil
	}
	var got time.Duration
	for _, a := range tl.arr[dir] {
		if a.Off >= last.Off {
			got = a.T
			break
		}
	}
	// A loss is proven if the lab has read all that came to its TCP, or if FIN is the end.
	if t, ok := tl.tcp[to]; got == 0 && tl.seenEnd[to].Kind == EvReset && (!ok || t.Text != "") {
		return []Finding{{Rule: "TUNNEL-15", Verdict: Undecided, At: tl.seenEnd[to].T, Text: "the receiver's own TCP may have thrown bytes away at the reset"}}
	}
	text := fmt.Sprintf("byte %d %s, which the proxy had received before the abort, arrives", last.Off, dir)
	f := tl.demand("TUNNEL-15", text, resumed, got, 0, tl.backlog(dir))
	if f.Verdict == Waiting && tl.seenEnd[to].T != 0 {
		f.Verdict = Rejected
		f.Text += ", but the connection ended without it"
	}
	return []Finding{f}
}

// kept: the proxy may keep a connection whose last CONNECT got a whole refusal
// or challenge (TUNNEL-18).
func (tl *timeline) kept(conn string) bool {
	class, over := "", false
	for _, e := range tl.replies {
		if e.Conn != conn {
			continue
		}
		switch e.Kind {
		case EvReply:
			class, over = classOf(e.Text), false
			if e.Text == "403close" || e.Text == "407close" {
				class = ""
			}
		case EvRest, EvBodyEnd:
			over = true
		}
	}
	return over && (class == "refusal" || class == "challenge")
}

// lost: a reset throws away what the proxy's TCP has not delivered yet. So the
// proxy may do it only when nothing is left, F after the cut, or at D.
func (tl *timeline) lost(limitF time.Duration) []Finding {
	if !tl.open() {
		return nil
	}
	var out []Finding
	for conn, t := range tl.tcp {
		// A FIN that was sent before counts as a byte.
		if t.Num <= t.Off+1 || conn != "c" && conn != tl.far() {
			continue
		}
		at := earliest(tl.gone[conn], tl.seenEnd[conn].T)
		other := tl.far()
		if conn != "c" {
			other = "c"
		}
		cut := tl.rst[other]
		if cut == 0 && !tl.sc.Off {
			cut = tl.head.T + LimitT
		}
		if over := tl.overT(); over != 0 && over < cut {
			cut = over + Soft // T came before the abort, which may only answer the proxy's own reset
		}
		if tl.rst[conn] != 0 || cut != 0 && at >= cut+limitF-Soft || tl.signal != 0 && at >= tl.signal+tl.sc.drain()-Soft {
			continue
		}
		rule := "TUNNEL-16"
		if tl.rst[other] != 0 {
			rule = "TUNNEL-15"
		}
		out = append(out, Finding{Rule: rule, Verdict: Rejected, At: at,
			Text: fmt.Sprintf("connection %s is reset while the proxy's TCP still has %d bytes that never arrived", conn, t.Num-t.Off)})
	}
	return out
}

// log: one line for every tunnel, with what it carried (TUNNEL-20).
func (tl *timeline) log() []Finding {
	var out []Finding
	bad := func(text string, at time.Duration) {
		out = append(out, Finding{Rule: "TUNNEL-20", Verdict: Rejected, Text: text, At: at})
	}
	if len(tl.logs) == 0 {
		over := earliest(tl.exit)
		if c, f := tl.gone["c"], tl.gone[tl.far()]; over == 0 && c != 0 && f != 0 {
			over = max(c, f)
		}
		if !tl.open() || over == 0 {
			return nil
		}
		// The rule names no time for it, except at D.
		f := Finding{Rule: "TUNNEL-20", Verdict: Waiting, At: over, Known: "tunnel-log", Clock: true, Watch: over + Soft,
			Text: "a line `tunnel closed` follows the end of the tunnel"}
		if tl.exit != 0 || tl.over != 0 {
			f.Verdict = Rejected
			f.Text += ", but the process has ended without it"
		} else if tl.now > f.Watch {
			f.Verdict = Undecided
			f.Text += ", but it has not come yet"
		}
		return []Finding{f}
	}
	if len(tl.logs) > 1 {
		bad("a second line `tunnel closed` for the same tunnel", tl.logs[1].T)
	}
	line := tl.logs[0]
	for _, c := range []struct {
		dir string
		n   int64
	}{{"up", line.Off}, {"down", line.Num}} {
		var sent, arrived int64
		for _, e := range tl.send[c.dir] {
			sent = max(sent, e.Off)
		}
		for _, e := range tl.arr[c.dir] {
			arrived = max(arrived, e.Off)
		}
		if line.Text == "completed" && !(c.dir == "up" && tl.sc.Link == "tls12") {
			arrived = sent
		}
		if passed, _, ok := tl.stuck(c.dir); ok {
			sent = min(sent, passed)
		}
		if c.n < arrived || c.n > sent {
			bad(fmt.Sprintf("the line counts %d bytes %s, but it was %d to %d", c.n, c.dir, arrived, sent), line.T)
		}
	}
	return out
}

// crowd: while K clients are served, one more gets nothing, and it is served
// when a place is free (TUNNEL-19). What follows is judged like any CONNECT.
func (tl *timeline) crowd() []Finding {
	for _, e := range []time.Duration{tl.conns["f1"], tl.whenHead()} {
		if e != 0 && (tl.came == 0 || e < tl.came) {
			return []Finding{{Rule: "TUNNEL-19", Verdict: Rejected, At: e, Text: "a client is served although K others are"}}
		}
	}
	return nil
}

func (tl *timeline) whenHead() time.Duration {
	if tl.head == nil {
		return 0
	}
	return tl.head.T
}

// ownName is the name of the proxy in Proxy-Status.
const ownName = "spnego-proxy"

// members splits a field value into the members of its list.
func members(value string) []string { return splitField(value, ',') }

func splitField(value string, sep byte) []string {
	var out []string
	quoted, from := false, 0
	for i := 0; i <= len(value); i++ {
		switch {
		case i == len(value) || value[i] == sep && !quoted:
			if m := strings.TrimSpace(value[from:i]); m != "" {
				out = append(out, m)
			}
			from = i + 1
		case value[i] == '\\' && quoted:
			i++
		case value[i] == '"':
			quoted = !quoted
		}
	}
	return out
}

// origin: Proxy-Status tells the proxy's own refusals from those of the upstream
// proxy (TUNNEL-9).
func (tl *timeline) origin(h head, at time.Duration) []Finding {
	bad := func(rule, known, text string) []Finding {
		return []Finding{{Rule: rule, Verdict: Rejected, At: at, Known: known, Text: text}}
	}
	p := h.proxyStatus()
	last, name, errName := p.last, p.name, p.cause
	classes := tl.classes()
	if len(classes) > 0 && classes[len(classes)-1] == "refusal" && h.status == 403 {
		reply := tl.lastReply()[0].Text
		var out []Finding
		list := p.before
		if name != ownName {
			if last != "" {
				list = append(list, last)
			}
			out = bad("TUNNEL-9", "received-status", fmt.Sprintf("the last member of Proxy-Status is %q and not the proxy's own", last))
		} else {
			if errName != "" || p.received != "403" {
				out = bad("TUNNEL-9", "", fmt.Sprintf("the last member of Proxy-Status is %q and does not say that a 403 was received", last))
			}
		}
		if want := passedMembers(reply); !slices.Equal(list, want) {
			out = append(out, bad("TUNNEL-9", "", fmt.Sprintf("the proxy leaves %q of the upstream in Proxy-Status, and not %q", list, want))...)
		}
		return out
	}
	want := ""
	switch {
	case tl.sc.Request != "good" && tl.sc.Request != "zero" && h.status == 400:
		want = "http_request_error"
	case tl.sc.Request == "port" && h.status == 403:
		want = "http_request_denied"
	case errName == "":
		return bad("TUNNEL-6", "", "a refusal of the proxy's own has no Proxy-Status with a cause")
	}
	if want != "" && (errName != want || name != ownName) {
		return bad("TUNNEL-9", "", fmt.Sprintf("the %d has %q in Proxy-Status, and not the error %s", h.status, last, want))
	}
	if name != ownName {
		return bad("TUNNEL-9", "", fmt.Sprintf("the last member of Proxy-Status names %q as the proxy", name))
	}
	return nil
}

// A full listener has no free place throughout W. The only permitted
// answer is the proxy's own 503. No exchange may start in the meantime.
func (tl *timeline) fullListener(limitF time.Duration) []Finding {
	var out []Finding
	bad := func(at time.Duration, text string) {
		out = append(out, Finding{Rule: "TUNNEL-19", At: at, Text: text, Verdict: Rejected})
	}
	if tl.full == 0 {
		bad(tl.now, "no waiting client recorded")
		return out
	}
	if t := tl.conns["f1"]; t != 0 {
		bad(t, "contact before a place was free")
	}
	due := tl.full + 3*time.Second
	if tl.head == nil {
		if tl.now <= due+time.Second && tl.seenEnd["c"].T == 0 {
			return append(out, Finding{Rule: "TUNNEL-19", Verdict: Waiting})
		}
		bad(due, "missing or late 503 after W")
		return out
	}
	h := parseHead(tl.head.Text)
	if tl.head.T < tl.dialStart+3*time.Second {
		bad(tl.head.T, "refusal before W")
	}
	if tl.head.T > due+time.Second {
		bad(tl.head.T, "late refusal after W")
	}
	closes := false
	for _, field := range h.fields.Values("Connection") {
		for option := range strings.SplitSeq(field, ",") {
			closes = closes || strings.EqualFold(strings.TrimSpace(option), "close")
		}
	}
	if h.status != 503 || h.proxyStatus().cause != "proxy_internal_response" || !closes || len(h.fields.Values("Retry-After")) != 0 {
		bad(tl.head.T, "want 503 proxy_internal_response, Connection close and no Retry-After")
	}
	out = append(out, tl.fields()...)
	if !tl.open() {
		out = append(out, tl.refusal(limitF)...)
	}
	return append(out, tl.log()...)
}
