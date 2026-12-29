package trace

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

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
	event int
	slot  int
}

type httpItem struct {
	conn int
	kind string
}

type recording struct {
	far    string
	req    string
	block  bool
	soon   bool
	nu, nd int
	http   []httpItem
	outs   []output
	known  []string
}

func (r recording) tla() string {
	var b strings.Builder
	logged := slices.ContainsFunc(r.outs, func(o output) bool { return o.kind == "log" })
	fmt.Fprintf(&b, "[far |-> %q, req |-> %q, block |-> %s, soon |-> %s, logged |-> %s, known |-> %s, nu |-> %d, nd |-> %d, http |-> <<",
		r.far, r.req, yes(r.block), yes(r.soon), yes(logged), set(r.known), r.nu, r.nd)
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
		fmt.Fprintf(&b, "\n  [k |-> %q, d |-> %q, n |-> %d, c |-> %d, e |-> %q, au |-> %d, ad |-> %d, eu |-> %s, ed |-> %s, ru |-> %s, rd |-> %d, h |-> %d, s |-> %s, f |-> %s]",
			o.kind, cmp.Or(o.dir, "-"), o.n, o.c, cmp.Or(o.e, "-"), o.au, o.ad, yes(o.eu), yes(o.ed), yes(o.ru), o.rd, o.h, yes(o.s), set(o.clocks))
	}
	b.WriteString(">>]")
	return b.String()
}

func set(list []string) string {
	quoted := make([]string, len(list))
	for i, s := range list {
		quoted[i] = fmt.Sprintf("%q", s)
	}
	return "{" + strings.Join(quoted, ", ") + "}"
}

func connIndex(name string) int {
	if strings.HasPrefix(name, "f") {
		return int(name[1] - '0')
	}
	return 0
}

func isInput(kind string) bool {
	switch kind {
	case EvConnect, EvSend, EvFin, EvRst, EvReply, EvRest, EvBody, EvBodyEnd, EvSignal:
		return true
	}
	return false
}

func isOutput(kind string) bool {
	switch kind {
	case EvConn, EvAsk, EvHead, EvRefBody, EvWhole, EvArr, EvEnd, EvReset, EvLog, EvExit:
		return true
	}
	return false
}

const maxArrivals = 5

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
	case "badcert":
		out.far = "tls_certificate_error"
	case "nottls":
		out.far = "tls_protocol_error"
	case "alert":
		out.far = "tls_alert_received"
	}
	evs := rec.Events
	if sc.Mode == "direct" && sc.Far == "accept" {
		conn := slices.IndexFunc(evs, func(e Event) bool { return e.Kind == EvConn })
		rst := slices.IndexFunc(evs, func(e Event) bool { return e.Kind == EvRst && strings.HasPrefix(e.Conn, "f") })
		out.soon = conn >= 0 && rst >= 0 && evs[rst].T-evs[conn].T < time.Second
	}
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

	var cur output
	var atLog output
	logIndex := -1
	var pieces []int64
	seen := map[string]int{}
	last := map[int]string{}
	ended := map[int]bool{}
	remote := false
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
			if kind == "403te" || kind == "403ps" || kind == "403hop" {
				kind = "403"
			}
			if status, _, ok := strings.Cut(kind, "nope"); ok {
				kind = status + "bad"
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
		case EvDone:
			for c := range last {
				cur.rd = max(cur.rd, c)
			}
			if sc.Mode == "direct" {
				cur.rd = 1
			}
			cur.ed = true
		}
		if !keep[i] {
			continue
		}
		cur.slot = i
		o := cur
		inFlight := logIndex >= 0 && (e.Kind == EvArr || e.Kind == EvEnd)
		if inFlight {
			o = atLog
		}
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
				remote = o.e == "remote"
			}
		case EvRefBody:
			if !remote {
				continue
			}
			o.kind = "part"
			for _, p := range pieces {
				if p <= e.Off {
					o.n++
				}
			}
		case EvWhole:
			o.kind, o.e = "whole", e.Text
			for _, p := range pieces {
				if p <= e.Off {
					o.n++
				}
			}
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
		case EvLog:
			if logIndex < 0 {
				logIndex, atLog = len(out.outs), cur
			}
			o.kind, o.e = "log", e.Text
		case EvExit:
			o.kind = "exit"
		}
		o.clocks = clocks(rec, evs, o.slot, limitF)
		if inFlight {
			out.outs = slices.Insert(out.outs, logIndex, o)
			logIndex++
		} else {
			out.outs = append(out.outs, o)
		}
	}
	return out
}

func refusalCause(rec *Record, e Event) string {
	h := parseHead(e.Text)
	p := h.proxyStatus()
	switch {
	case rec.Scenario.Request != "good" && rec.Scenario.Request != "zero" && (h.status == 400 || h.status == 403):
		return fmt.Sprint(h.status)
	case h.status == 403 && upstreamRefused(rec, e.T):
		return "remote"
	case h.status == 503 && rec.has(EvSignal, ""):
		return "stop"
	case p.cause != "":
		name := p.cause
		switch {
		case h.status == 504 && rec.Scenario.Setup && namesS(rec, name, e.T):
			return "setup"
		case name == "proxy_internal_error" && p.received == "407" && h.status != 504:
			return "407"
		}
		return name
	}
	return "?"
}

func namesS(rec *Record, name string, t time.Duration) bool {
	var due time.Duration
	for _, e := range rec.Events {
		if e.Kind == EvConnect {
			due = e.T + LimitS
		}
	}
	if name == "connection_timeout" && t < due-Soft {
		return false
	}
	from := min(due, t) - Soft
	reaching := []string{"connection_timeout", "proxy_internal_error"}
	if rec.Scenario.Mode == "direct" {
		reaching = append(reaching, "dns_timeout")
	}
	waits, ok := reaching, false
	for _, e := range rec.Events {
		if e.T > t {
			break
		}
		next := waits
		switch {
		case e.Kind == EvConn:
			next = []string{"proxy_internal_error", "connection_write_timeout"}
			if rec.Scenario.Link != "plain" {
				next = append(next, "connection_timeout")
			}
		case e.Kind == EvAsk:
			next = []string{"http_response_timeout"}
		case e.Kind == EvReply && classOf(e.Text) == "challenge":
			next = append([]string{"http_response_timeout", "connection_write_timeout"}, reaching...)
		default:
			continue
		}
		ok = ok || e.T > from && slices.Contains(waits, name)
		waits = next
	}
	return ok || slices.Contains(waits, name)
}

func upstreamRefused(rec *Record, before time.Duration) bool {
	for _, e := range rec.Events {
		if e.Kind == EvReply && e.T < before && classOf(e.Text) == "refusal" {
			return true
		}
	}
	return false
}

func clocks(rec *Record, evs []Event, i int, limitF time.Duration) []string {
	sc := rec.Scenario
	t := evs[i].T + Soft
	var out []string
	var c0, open, signal, replied, whole time.Duration
	var left, lost time.Duration
	var refused bool
	far := ""
	for _, e := range evs[:i+1] {
		switch e.Kind {
		case EvConnect:
			c0 = e.T
			if sc.Mode == "direct" {
				open = e.T
			}
		case EvConn:
			far, lost = e.Conn, 0
		case EvReply:
			switch classOf(e.Text) {
			case "agreement":
				open = e.T
			case "refusal":
				replied, refused = e.T, true
			}
		case EvBody:
			replied = e.T
		case EvBodyEnd:
			whole = e.T
		case EvSignal:
			signal = e.T
		case EvRst:
			switch e.Conn {
			case "c":
				left = first(left, e.T)
			case far:
				lost = first(lost, e.T)
			}
		case EvFin:
			if e.Conn == far && sc.Link == "tls12" {
				lost = first(lost, e.T)
			}
		}
	}
	if t >= c0+LimitC {
		out = append(out, "C")
	}
	if sc.Setup && t >= c0+LimitS {
		out = append(out, "S")
	}
	if !sc.Off {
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
	origin := earliest(left, lost)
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
	if signal != 0 && t >= signal+sc.drain() {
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

type span struct{ from, to time.Duration }

func spans(evs []Event, dir string) []span {
	var out []span
	for i, e := range evs {
		if e.Kind != EvArr || dir != "" && e.Dir != dir {
			continue
		}
		for _, s := range evs[:i] {
			if s.Kind == EvSend && s.Dir == e.Dir && s.Off >= e.Off {
				out = append(out, span{s.T, e.T})
				break
			}
		}
	}
	return out
}

func quiet(evs []Event, i int, dir string, open, t time.Duration) bool {
	all := spans(evs, dir)
	from := open
	for _, s := range all {
		if s.to < evs[i].T {
			from = max(from, s.from)
		}
	}
	starts := []time.Duration{open}
	for _, s := range all {
		starts = append(starts, s.from)
	}
	for _, a := range starts {
		end := max(a+LimitT-Soft, from)
		if a < open || end > evs[i].T {
			continue
		}
		ok := true
		for _, s := range all {
			if s.from > a && s.to < end {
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
