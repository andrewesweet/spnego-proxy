package trace

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// output is one line of a recording as TunnelTrace.tla reads it: something the
// proxy did, and what the environment had done before it.
type output struct {
	kind   string
	dir    string
	n, c   int
	e      string
	au, ad int
	eu, ed bool
	ru     bool
	rd     int
	h      int
	s      bool
	clocks []string

	at    time.Duration
	event int // index in Record.Events
}

type httpItem struct {
	conn int
	kind string
}

// recording is one exchange for TLC.
type recording struct {
	far    string
	req    string
	block  bool
	nu, nd int
	http   []httpItem
	outs   []output
}

func (r recording) tla() string {
	var b strings.Builder
	yes := func(v bool) string { return strings.ToUpper(fmt.Sprint(v)) }
	fmt.Fprintf(&b, "[far |-> %q, req |-> %q, block |-> %s, nu |-> %d, nd |-> %d, http |-> <<", r.far, r.req, yes(r.block), r.nu, r.nd)
	for i, h := range r.http {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "[c |-> %d, k |-> %q]", h.conn, h.kind)
	}
	b.WriteString(">>, outs |-> <<")
	for i, o := range r.outs {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "\n  [k |-> %q, d |-> %q, n |-> %d, c |-> %d, e |-> %q, au |-> %d, ad |-> %d, eu |-> %s, ed |-> %s, ru |-> %s, rd |-> %d, h |-> %d, s |-> %s, f |-> {",
			o.kind, cmp.Or(o.dir, "-"), o.n, o.c, cmp.Or(o.e, "-"), o.au, o.ad, yes(o.eu), yes(o.ed), yes(o.ru), o.rd, o.h, yes(o.s))
		for j, c := range o.clocks {
			if j > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "%q", c)
		}
		b.WriteString("}]")
	}
	b.WriteString(">>]")
	return b.String()
}

func connIndex(name string) int {
	if strings.HasPrefix(name, "f") {
		return int(name[1] - '0')
	}
	return 0
}

// isInput tells the environment's events from the proxy's.
func isInput(kind string) bool {
	switch kind {
	case EvConnect, EvSend, EvFin, EvRst, EvReply, EvRest, EvBody, EvBodyEnd, EvSignal:
		return true
	}
	return false
}

func isOutput(kind string) bool {
	switch kind {
	case EvConn, EvAsk, EvHead, EvRefBody, EvWhole, EvArr, EvEnd, EvReset, EvExit:
		return true
	}
	return false
}

// maxArrivals bounds the arrivals of one direction that TLC sees. To leave one
// out makes the check weaker and never wrong.
const maxArrivals = 5

// abstract turns a record into a recording. Bytes become units: a stream is
// cut where an arrival that matters ended, and where the sender stopped.
func abstract(rec *Record, limitF time.Duration) recording {
	sc := rec.Scenario
	out := recording{far: sc.Far, req: sc.Request, block: sc.Block}
	switch sc.Far {
	case "refuse":
		out.far = "connection_refused"
	case "nxdomain":
		out.far = "dns_error"
	case "hang":
		out.far = "ignore"
	case "badcert", "nottls":
		// Any of three types is right. The model wants to know which one.
		out.far = "tls_protocol_error"
		for _, e := range rec.Events {
			if e.Kind == EvHead {
				if c := refusalCause(rec, e); c == "tls_certificate_error" || c == "tls_alert_received" {
					out.far = c
				}
			}
		}
	}
	evs := rec.Events
	keep := map[int]bool{}
	arrivals := map[string][]int{}
	for i, e := range evs {
		if !isOutput(e.Kind) {
			continue
		}
		keep[i] = true
		if e.Kind != EvArr && e.Kind != EvRefBody {
			continue
		}
		// An arrival tells nothing if a later one of the same stream follows
		// before anything else happens.
		for _, l := range evs[i+1:] {
			if isInput(l.Kind) || isOutput(l.Kind) && (l.Kind != e.Kind || l.Dir != e.Dir) {
				break
			}
			if l.Kind == e.Kind {
				keep[i] = false
				break
			}
		}
		if keep[i] && e.Kind == EvArr {
			arrivals[e.Dir] = append(arrivals[e.Dir], i)
		}
	}
	for _, list := range arrivals {
		for len(list) > maxArrivals {
			mid := len(list) / 2
			keep[list[mid]] = false
			list = slices.Delete(list, mid, mid+1)
		}
	}

	cuts := map[string][]int64{}
	for i, e := range evs {
		if keep[i] && e.Kind == EvArr {
			cuts[e.Dir] = append(cuts[e.Dir], e.Off)
		}
	}
	total := map[string]int64{}
	for _, e := range evs {
		if e.Kind == EvSend {
			total[e.Dir] = max(total[e.Dir], e.Off)
		}
	}
	for dir, n := range total {
		cuts[dir] = append(cuts[dir], n)
	}
	for dir := range cuts {
		slices.Sort(cuts[dir])
		cuts[dir] = slices.Compact(cuts[dir])
	}
	units := func(dir string, off int64) int {
		n := 0
		for _, c := range cuts[dir] {
			if c <= off {
				n++
			}
		}
		return n
	}
	out.nu, out.nd = units("up", total["up"]), units("down", total["down"])

	var cur output // what the environment has done so far
	var pieces []int64
	seen := map[string]int{}
	last := map[int]string{} // class of the last answer on a connection
	ended := map[int]bool{}  // a refusal was sent to its end
	add := func(conn int, kind string) { out.http = append(out.http, httpItem{conn, kind}); cur.h++ }
	for i, e := range evs {
		conn := connIndex(e.Conn)
		switch e.Kind {
		case EvSend:
			if e.Dir == "up" {
				cur.au = units("up", e.Off)
			} else {
				cur.ad = units("down", e.Off)
			}
		case EvFin:
			switch {
			case e.Dir == "up":
				cur.eu = true
			case sc.Mode == "direct" || last[conn] == "agreement":
				cur.ed = true
			case last[conn] == "refusal" && !ended[conn]:
				add(conn, "cut")
			case last[conn] != "refusal":
				add(conn, "fin")
			}
		case EvRst:
			if e.Conn == "c" {
				cur.ru = true
			} else {
				cur.rd = conn
			}
		case EvReply:
			last[conn] = classOf(e.Text)
			kind := e.Text
			if kind == "403te" {
				kind = "403"
			}
			add(conn, kind)
		case EvRest:
			add(conn, "rest")
		case EvBody:
			pieces = append(pieces, e.Off)
			add(conn, "piece")
		case EvBodyEnd:
			ended[conn] = true
			add(conn, "end")
		case EvSignal:
			cur.s = true
		}
		if !keep[i] {
			continue
		}
		o := cur
		o.at, o.event, o.dir, o.c = e.T, i, e.Dir, conn
		switch e.Kind {
		case EvConn:
			o.kind, o.n = "conn", conn
		case EvAsk:
			o.kind, o.n = "ask", int(e.Num)
		case EvHead:
			o.kind, o.n = "ok", int(e.Num)
			if e.Num/100 != 2 {
				o.kind, o.e = "ref", refusalCause(rec, e)
			}
		case EvRefBody:
			if last[max(1, conn)] != "refusal" && last[2] != "refusal" {
				continue // the content of a refusal of the proxy's own
			}
			o.kind = "part"
			for _, p := range pieces {
				if p <= e.Off {
					o.n++
				}
			}
		case EvWhole:
			o.kind, o.e = "whole", e.Text
		case EvArr:
			o.kind, o.n = "arr", units(e.Dir, e.Off)
			seen[e.Dir] = o.n
		case EvEnd:
			o.kind, o.n = "end", seen[e.Dir]
			if e.Text == "cut" {
				o.e = "cut"
			}
		case EvReset:
			o.kind, o.n = "reset", seen[e.Dir]
		case EvExit:
			o.kind = "exit"
		}
		o.clocks = clocks(rec, evs, i, limitF)
		out.outs = append(out.outs, o)
	}
	return out
}

// refusalCause names the cause of a refusal as the model does.
func refusalCause(rec *Record, e Event) string {
	h := parseHead(e.Text)
	status := strings.Join(h.fields.Values("Proxy-Status"), ", ")
	switch {
	case rec.Scenario.Request != "good" && rec.Scenario.Request != "zero" && (h.status == 400 || h.status == 403):
		return fmt.Sprint(h.status)
	case h.status == 403 && upstreamRefused(rec, e.T):
		return "remote"
	case receivedParam.MatchString(status) && receivedParam.FindStringSubmatch(status)[1] == "407":
		return "407"
	case h.status == 503 && rec.has(EvSignal, ""):
		return "stop"
	case errorParam.MatchString(status):
		return errorParam.FindStringSubmatch(status)[1]
	}
	return "?"
}

func upstreamRefused(rec *Record, before time.Duration) bool {
	for _, e := range rec.Events {
		if e.Kind == EvReply && e.T < before && classOf(e.Text) == "refusal" {
			return true
		}
	}
	return false
}

// clocks returns the clocks that can have expired between the output before
// event i and event i. A clock starts at the earliest at the last moment that
// its origin cannot precede, so no clock is left out that the proxy could have
// seen expire.
func clocks(rec *Record, evs []Event, i int, limitF time.Duration) []string {
	sc := rec.Scenario
	t := evs[i].T + Early
	var out []string
	var c0, open, signal, replied, whole, drain time.Duration
	var refused bool
	for _, e := range evs[:i+1] {
		switch e.Kind {
		case EvConnect:
			c0 = e.T
			if sc.Mode == "direct" {
				open = e.T
			}
		case EvReply:
			switch classOf(e.Text) {
			case "agreement":
				open = e.T
			case "refusal":
				replied, refused = e.T, true
			}
		case EvBody:
			replied = e.T // R starts anew at the earliest with bytes that it reads
		case EvBodyEnd:
			whole = e.T
		case EvSignal:
			signal = e.T
		case EvRst:
			drain = first(drain, e.T)
		case EvFin:
			if e.Dir == "down" && sc.Link == "tls12" {
				drain = first(drain, e.T)
			}
		}
	}
	if t >= c0+LimitC {
		out = append(out, "C")
	}
	if !sc.Off {
		// The client has seen content, so the proxy has read what came before it.
		origin := c0
		if refused {
			for _, e := range evs[:i] {
				if e.Kind == EvHead || e.Kind == EvRefBody {
					for _, s := range evs[:i] {
						if s.Kind == EvReply && e.Kind == EvHead || s.Kind == EvBody && e.Kind == EvRefBody && s.Off <= e.Off {
							if s.T < e.T {
								origin = max(origin, s.T)
							}
						}
					}
				}
			}
		}
		if t >= origin+LimitR {
			out = append(out, "R")
		}
	}
	if t >= max(c0, replied)+limitF || t >= c0+limitF && !refused {
		out = append(out, "Fbody")
	}
	origin := drain
	if origin == 0 && open == 0 || refused || !agreed(evs[:i]) {
		origin = max(c0, whole)
	}
	if origin != 0 && t >= origin+limitF {
		out = append(out, "Fdrain")
	}
	if !sc.Off && open != 0 {
		for _, c := range []struct{ name, dir string }{{"idle", ""}, {"writeup", "up"}, {"writedown", "down"}} {
			if quiet(evs, i, c.dir, open, t) {
				out = append(out, c.name)
			}
		}
	}
	if signal != 0 && t >= signal+LimitD {
		out = append(out, "D")
	}
	return out
}

func first(a, b time.Duration) time.Duration {
	if a == 0 {
		return b
	}
	return min(a, b)
}

func agreed(evs []Event) bool {
	for _, e := range evs {
		if e.Kind == EvHead && e.Num/100 == 2 || e.Kind == EvArr {
			return true
		}
	}
	return false
}

// span is a time in which the proxy surely moved a byte: between its sending
// and its arrival.
type span struct{ from, to time.Duration }

func spans(evs []Event, dir string) []span {
	var out []span
	for i, e := range evs {
		if e.Kind != EvArr || dir != "" && e.Dir != dir {
			continue
		}
		// The byte that ended this arrival was sent at the earliest here.
		for _, s := range evs[:i] {
			if s.Kind == EvSend && s.Dir == e.Dir && s.Off >= e.Off {
				out = append(out, span{s.T, e.T})
				break
			}
		}
	}
	return out
}

// quiet reports whether T can have passed without progress (in dir, or in
// both directions) and have ended after the last output before event i.
func quiet(evs []Event, i int, dir string, open, t time.Duration) bool {
	all := spans(evs, dir)
	from := open
	for _, s := range all {
		if s.to < evs[i].T { // it is in the model before this slot
			from = max(from, s.from)
		}
	}
	starts := []time.Duration{open}
	for _, s := range all {
		starts = append(starts, s.from)
	}
	for _, a := range starts {
		end := a + LimitT
		if a < open || end > t || end < from {
			continue
		}
		ok := true
		for _, s := range all {
			if s.from > a && s.to < end-Early {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
