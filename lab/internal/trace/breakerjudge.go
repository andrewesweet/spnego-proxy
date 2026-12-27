package trace

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// unit is the resolution of the times that TLC sees.
const unit = 100 * time.Microsecond

// all is what BreakerTrace.tla prints for a recording that is explained to its end.
const all = 2000000000

// item is something in a record that a behaviour of the model must produce.
type item struct {
	at    int64
	what  string // as, proof, tgs, renew, refused, ok
	i     int64  // request or exchange
	value string
	event int
}

// lifeRecording is one life of a proxy for TLC. Its requests have new numbers:
// the CONNECTs come first.
type lifeRecording struct {
	n, tries int
	last     int64
	conn     int // number of CONNECTs
	arr      [maxClients]int64
	evs      []string
	files    []string
	down     []string
	ex       []string
	up       [maxClients][]string
	out      [maxClients]string
	known    []string // differences that may explain it
	items    []item
	rows     bool // compare the observed refusal rows as well as the order
}

// values are the names of the passwords in Breaker.tla, whose file holds P at first.
var values = map[string]string{"right": "P", "wrong": "Q", "empty": "empty", "gone": "unreadable"}

// plain reports whether an arrival is that of another request than a CONNECT.
func (e Event) plain() bool { return e.Text == "plain" }

func abstractLife(rec *Record) lifeRecording {
	out := lifeRecording{n: rec.Scenario.Threshold, tries: rec.Tries}
	at := func(t time.Duration) int64 { return int64(t/unit) + 1 }
	if f := rec.Scenario.First; f != "right" {
		out.files = append(out.files, fmt.Sprintf(`[v |-> %q, t |-> 0, slack |-> 0]`, values[f]))
	}
	number := map[int64]int{} // of a request in the model
	for _, plain := range []bool{false, true} {
		for _, e := range rec.Events {
			if e.Kind == EvArrive && e.plain() == plain {
				number[e.Num] = len(number) + 1
				if !plain {
					out.conn++
				}
			}
		}
	}
	type fate struct {
		kind string
		t    int64
	}
	type sending struct {
		t, denied int64
		from      int64 // the exchange that granted its ticket
	}
	fates := map[int64]fate{}
	rows := map[int64]string{}
	ups := map[int64][]sending{}
	last, bodies := "", map[string]bool{}
	read := map[int64]bool{}
	granted := map[string]int64{} // the exchange that granted a ticket
	said := map[int64]int64{}
	var down int64 // no KDC can be reached since then
	for _, e := range rec.Events {
		switch e.Kind {
		case EvRead:
			read[e.Num] = true
		case EvSaid:
			said[e.Num] = at(e.T)
		}
	}
	for n, e := range rec.Events {
		t := at(e.T)
		switch e.Kind {
		case EvArrive:
			out.arr[number[e.Num]-1] = t
		case EvLeave:
			out.evs = append(out.evs, fmt.Sprintf(`[k |-> "leave", i |-> %d, t |-> %d]`, number[e.Num], t))
		case EvSaid:
			if e.Ticket != "" && granted[e.Ticket] == 0 {
				granted[e.Ticket] = e.Num
			}
			end, due := int64(all), int64(all) // later than any recording
			if e.End != 0 && e.End < 24*time.Hour/2 {
				end = at(e.End)
			}
			if e.Due != 0 && e.Due < 24*time.Hour/2 {
				due = at(e.Due)
			}
			out.evs = append(out.evs, fmt.Sprintf(`[k |-> "answer", c |-> %q, x |-> %d, g |-> %d, t |-> %d, read |-> %s, end |-> %d, due |-> %d, renew |-> %s]`,
				e.Text, e.Num, granted[e.Ticket], t, yes(read[e.Num]), end, due, yes(e.Renew)))
		case EvFile:
			out.files = append(out.files, fmt.Sprintf(`[v |-> %q, t |-> %d, slack |-> 10000]`, values[e.Text], t))
		case EvNet:
			if e.Text == "down" {
				down = t
			} else {
				out.down, down = append(out.down, fmt.Sprintf("<<%d,%d>>", down, t)), 0
			}
		case EvAsked:
			kind, proof, _ := strings.Cut(e.Text, " ")
			value, _, _ := strings.Cut(proof, " ")
			out.ex = append(out.ex, fmt.Sprintf(`[k |-> %q, v |-> %q, t |-> %d, again |-> %s, read |-> %s, said |-> %d, from |-> %d]`,
				kind, values[value], t, yes(proof != "" && proof == last || proof == "" && e.ID != "" && bodies[e.ID]), yes(read[e.Num]), said[e.Num], granted[e.Ticket]))
			if proof != "" {
				last = proof
			}
			bodies[e.ID] = true
			out.items = append(out.items, item{t, kind, e.Num, value, n})
		case EvToken:
			ups[e.Num] = append(ups[e.Num], sending{t: t, from: granted[e.Ticket]})
			out.items = append(out.items, item{t, "ok", e.Num, "", n})
		case EvDeny:
			if l := ups[e.Num]; len(l) > 0 {
				l[len(l)-1].denied = t
			}
		case EvHead:
			i := connNumber(e.Conn)
			if e.T0 != 0 {
				t = at(e.T0)
			}
			switch {
			case fates[i].kind != "":
			case fromLab(e):
				fates[i] = fate{"ok", t}
			case e.Num == 504 && rec.Scenario.Setup:
				// S has passed. For the attempt that is a client that has left.
				out.evs = append(out.evs, fmt.Sprintf(`[k |-> "leave", i |-> %d, t |-> %d]`, number[i], t))
				fates[i] = fate{"none", 0}
			default:
				fates[i] = fate{"refused", t}
				if e.Num == 500 || e.Num == 503 {
					h, _, _ := finalAnswer(e.Text)
					retry, _ := strconv.ParseUint(h.fields.Get("Retry-After"), 10, 31)
					// Longer than any possible wait, and small enough for TLC.
					rows[i] = fmt.Sprintf(", status |-> %d, retry |-> %d", e.Num, min(retry, 100))
					out.rows = true
				}
				out.items = append(out.items, item{t, "refused", i, "", n})
			}
		}
	}
	if n := len(rec.Events); n > 0 {
		out.last = at(rec.Events[n-1].T)
		if down != 0 {
			out.down = append(out.down, fmt.Sprintf("<<%d,%d>>", down, out.last))
		}
	}
	for i := range out.out {
		out.out[i] = `[k |-> "none", t |-> 0]`
	}
	for client, i := range number {
		if f := fates[client]; f.kind != "" {
			out.out[i-1] = fmt.Sprintf(`[k |-> %q, t |-> %d%s]`, f.kind, f.t, rows[client])
		}
		for _, u := range ups[client] {
			out.up[i-1] = append(out.up[i-1], fmt.Sprintf(`[t |-> %d, no |-> %s, at |-> %d, from |-> %d]`, u.t, yes(u.denied != 0), u.denied, u.from))
		}
	}
	return out
}

func yes(v bool) string { return strings.ToUpper(strconv.FormatBool(v)) }

func connNumber(name string) int64 {
	n, _ := strconv.ParseInt(strings.TrimLeft(name, "cuk"), 10, 64)
	return n
}

// fromLab reports whether an answer comes from the lab's upstream proxy.
func fromLab(e Event) bool {
	h, _, _ := finalAnswer(e.Text)
	return (h.status == 200 || h.status == 403 || h.status == 407) && h.fields.Get("X-Lab") == "1"
}

func (r lifeRecording) tla() string {
	list := func(l []string) string { return "<<" + strings.Join(l, ",\n   ") + ">>" }
	var ups, known []string
	for _, u := range r.up {
		ups = append(ups, list(u))
	}
	for _, id := range r.known {
		known = append(known, strconv.Quote(id))
	}
	return fmt.Sprintf("[rows |-> %s, known |-> {%s}, last |-> %d, conn |-> %d, arr |-> <<%s>>,\n  evs |-> %s,\n  files |-> %s,\n  down |-> %s,\n  ex |-> %s,\n  up |-> %s,\n  out |-> %s]",
		yes(r.rows), strings.Join(known, ","), r.last, r.conn, strings.Trim(strings.ReplaceAll(fmt.Sprint(r.arr), " ", ","), "[]"),
		list(r.evs), list(r.files), list(r.down), list(r.ex), list(ups), list(r.out[:]))
}

const breakerConfig = `SPECIFICATION TraceSpec
CONSTANTS
  N = %d
  Tries = %d
  C = %d
  L = %d
  Pause = %d
  Clients = %d
  Sec = %d
  Soon = %d
  First = %d
  Horizon = 0
  Span = "shared"
  Fixed = FALSE
  Mode = "password"
  Live = FALSE
  Fault = "none"
  Menu <- Steps
  Kdcs <- OneKdc
  Plan <- NoPlan
  NewTgt <- RecTgt
  Ends <- RecEnds
  OldAllowed <- RecOld
  WayOpen <- RecWay
  Observe <- Unwatched
  Check <- Unchecked
  Recs <- Recordings
VIEW View
CONSTRAINT Open1
INVARIANT Report
CHECK_DEADLOCK FALSE
`

func lifeModule(recs []lifeRecording) string {
	var b strings.Builder
	b.WriteString("---- MODULE Run ----\nEXTENDS BreakerTrace\nRecordings == <<\n")
	for i, r := range recs {
		if i > 0 {
			b.WriteString(",\n")
		}
		b.WriteString(r.tla())
	}
	b.WriteString(">>\n====\n")
	return b.String()
}

// plantedLives returns a life that the model must explain and one that it must
// not: a rejected password, and one that is tried again 1.2 s later.
func plantedLives() (good, bad *Record) {
	ms := time.Millisecond
	events := []Event{
		{T: 10 * ms, Conn: "c1", Kind: EvArrive, Num: 1},
		{T: 11 * ms, Conn: "k", Kind: EvAsked, Num: 1, Text: "as"},
		{T: 12 * ms, Conn: "k", Kind: EvSaid, Num: 1, Text: "25"},
		{T: 13 * ms, Conn: "k", Kind: EvAsked, Num: 2, Text: "proof wrong aa"},
		{T: 14 * ms, Conn: "k", Kind: EvSaid, Num: 2, Text: "24"},
		{T: 14 * ms, Conn: "k", Kind: EvRead, Num: 2},
		{T: 15 * ms, Conn: "c1", Kind: EvHead, Num: 502, Text: "HTTP/1.1 502 Bad Gateway\r\n\r\n"},
	}
	s := &Scenario{Mode: "breaker", First: "wrong"}
	good = &Record{Scenario: s, Events: events}
	bad = &Record{Scenario: s, Events: append(slices.Clone(events),
		Event{T: 1215 * ms, Conn: "c2", Kind: EvArrive, Num: 2},
		Event{T: 1216 * ms, Conn: "k", Kind: EvAsked, Num: 3, Text: "as"},
		Event{T: 1217 * ms, Conn: "c2", Kind: EvHead, Num: 502, Text: "HTTP/1.1 502 Bad Gateway\r\n\r\n"})}
	return good, bad
}

// window is how much later than the proxy the lab may see something, in units,
// and how much later than another request of the same instant one may be judged.
type window struct{ sec, soon int64 }

// Most lives need no more than the narrow window, in which TLC has a tenth of
// the states. What it explains, the wide one explains too. Only the wide one,
// with the 1 s that the rules allow, can reject.
var (
	narrow = window{30, 10}
	middle = window{200, 20} // for the search for shorter scenarios, whose result is judged again
	wide   = window{10000, 10000}
)

// lifeGroup is what the lives of one TLC run share: N and M.
type lifeGroup struct{ n, tries int }

// ExplainLives judges the recordings of a group, first as they are. known[i] are
// the differences that touch recording i. They are allowed only for one that has
// no other explanation, and then the result names those that it needs.
func (t *TLC) ExplainLives(ctx context.Context, group lifeGroup, last window, recs []lifeRecording, known [][]string) ([]explained, error) {
	got, err := t.explainLives(ctx, group, narrow, recs)
	if err != nil {
		return nil, err
	}
	var rest []lifeRecording
	var owner []int
	for i, e := range got {
		if e.accepted() {
			continue
		}
		rest, owner = append(rest, recs[i]), append(owner, i)
		if len(known[i]) > 0 {
			r := recs[i]
			r.known = known[i]
			rest, owner = append(rest, r), append(owner, i)
		}
	}
	if len(rest) == 0 {
		return got, nil
	}
	again, err := t.explainLives(ctx, group, last, rest)
	if err != nil {
		return nil, err
	}
	for k, e := range again {
		i := owner[k]
		if len(rest[k].known) == 0 {
			got[i] = e
		} else if !got[i].accepted() && (e.accepted() || e.Got > got[i].Got) {
			got[i] = e
		}
	}
	return got, t.fewestLives(ctx, group, last, recs, known, got)
}

// fewestLives tries smaller choices of differences for the lives that needed more
// than one. TLC stops at the first way that explains a life, and that way may use
// more than another one.
func (t *TLC) fewestLives(ctx context.Context, group lifeGroup, last window, recs []lifeRecording, known [][]string, got []explained) error {
	var tries []lifeRecording
	var owner []int
	for i, e := range got {
		if !e.accepted() || len(e.Used) < 2 {
			continue
		}
		for _, ids := range subsets(known[i], len(e.Used)) {
			if len(ids) == 0 {
				continue
			}
			r := recs[i]
			r.known = ids
			tries, owner = append(tries, r), append(owner, i)
		}
	}
	if len(tries) == 0 {
		return nil
	}
	again, err := t.explainLives(ctx, group, last, tries)
	if err != nil {
		return err
	}
	for k, e := range again {
		if i := owner[k]; e.accepted() && len(tries[k].known) < len(got[i].Used) {
			got[i].Used = tries[k].known
		}
	}
	return nil
}

func (t *TLC) explainLives(ctx context.Context, group lifeGroup, w window, recs []lifeRecording) ([]explained, error) {
	good, bad := plantedLives()
	list := append([]lifeRecording{abstractLife(good), abstractLife(bad)}, recs...)
	cfg := fmt.Sprintf(breakerConfig, group.n, group.tries, int64(LimitCB/unit), int64(LimitL/unit), int64(LimitZ/unit), maxClients,
		w.sec, w.soon, int64(time.Second/unit))
	got, err := t.run(ctx, lifeModule(list), cfg, len(list))
	if err != nil {
		return nil, err
	}
	if !got[0].accepted() || got[1].Got != int(list[1].items[3].at) {
		return nil, fmt.Errorf("TLC judged the planted lives wrongly: %v, %v", got[0], got[1])
	}
	return got[2:], nil
}

// BreakerDifferences are what lab/spec/DIFFERENCES.md names for the breaker.
var BreakerDifferences = []Difference{
	{ID: "breaker-counts-refusals", Rule: "BREAKER-8", Text: "a refusal after a rejected password counts as a failure and can open the breaker"},
	{ID: "burst-attempts", Rule: "BREAKER-2", Text: "after a failed attempt the requests that waited for it make another one"},
	{ID: "early-refresh", Rule: "BREAKER-6", Text: "an old TGT is replaced in the path of a request or not at all"},
	{ID: "short-ticket", Rule: "BREAKER-6", Text: "with a TGT that lives for less than 30 s more, a library sends another AS request without a proof", Off: true},
	{ID: "proof-limit", Rule: "BREAKER-15", Text: "nothing limits the number of proofs", Flag: "password-tries"},
}

// touching returns the known differences that can matter for a life.
func touching(rec *Record, known []Difference) []string {
	var out []string
	burst, old, denied, short := false, false, false, false
	arrived := 0
	end := rec.Events[len(rec.Events)-1].T
	for _, e := range rec.Events {
		switch {
		case e.Kind == EvArrive:
			arrived++
			burst = burst || arrived > 1
		case e.Kind == EvHead || e.Kind == EvLeave:
			arrived--
		case e.Kind == EvDeny:
			denied = true
		case e.Due != 0 && e.Due < end+time.Second:
			old = true
		}
		short = short || e.Due != 0 && e.End < e.T+31*time.Second
	}
	for id, on := range map[string]bool{
		"breaker-counts-refusals": true, "burst-attempts": burst, "early-refresh": old, "short-ticket": short, "second-connect": denied,
	} {
		if on && isKnown(known, id) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// JudgeBreaker gives every life a verdict. TLC rejects what it cannot explain in the last window.
func JudgeBreaker(ctx context.Context, tlc *TLC, recs []*Record, known []Difference, last window) ([]*Judgement, error) {
	out := make([]*Judgement, len(recs))
	type lives struct {
		recs  []lifeRecording
		known [][]string
		owner []int
		got   []explained
		wrong map[int]bool
	}
	groups := map[lifeGroup]*lives{}
	longest := patience(recs)
	for i, r := range recs {
		j := &Judgement{Record: r, Verdict: Accepted}
		out[i] = j
		if r == nil || r.Void != "" {
			j.Verdict = ToolError
			text := "the scenario did not run"
			if r != nil {
				text = r.Void
			}
			j.add(Finding{Verdict: ToolError, Text: text})
			continue
		}
		found := breakerLimits(r)
		if f := tooSoon(r, longest); f != nil {
			found = append(found, *f)
		}
		for _, f := range found {
			if f.Known != "" && isKnown(known, f.Known) {
				j.also([]string{f.Known})
				continue
			}
			j.add(f)
			if rank(f.Verdict) > rank(j.Verdict) || f.Verdict == ToolError {
				j.Verdict, j.Layer = f.Verdict, "limits"
			}
		}
		if j.Verdict == ToolError {
			continue
		}
		rec := abstractLife(r)
		key := lifeGroup{rec.n, rec.tries}
		if groups[key] == nil {
			groups[key] = &lives{}
		}
		g := groups[key]
		g.recs, g.known, g.owner = append(g.recs, rec), append(g.known, touching(r, known)), append(g.owner, i)
	}
	var errs []error
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 2)
	for key, g := range groups {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			// Judge order even when the old status is the first thing on
			// the wire. Only a recording with the right order can establish
			// which causes and waits are possible.
			order := slices.Clone(g.recs)
			for i := range order {
				order[i].rows = false
			}
			got, err := tlc.ExplainLives(ctx, key, last, order, g.known)
			if err == nil {
				var check []lifeRecording
				var owners []int
				for i, r := range g.recs {
					if !r.rows || !got[i].accepted() {
						continue
					}
					r.known = got[i].Used
					check = append(check, r)
					owners = append(owners, i)
				}
				if len(check) > 0 {
					var rows []explained
					rows, err = tlc.explainLives(ctx, key, last, check)
					g.wrong = map[int]bool{}
					for i, reply := range rows {
						g.wrong[owners[i]] = !reply.accepted()
					}
				}
			}
			mu.Lock()
			defer mu.Unlock()
			g.got = got
			if err != nil {
				errs = append(errs, err)
			}
		})
	}
	wg.Wait()
	if len(errs) > 0 {
		return out, errors.Join(errs...)
	}
	for _, g := range groups {
		for k, rec := range g.recs {
			j := out[g.owner[k]]
			if g.wrong[k] {
				j.add(Finding{Rule: "BREAKER-13", Verdict: Rejected, Text: "no possible attempt gives these statuses and Retry-After values"})
				j.Verdict, j.Layer = Rejected, "order"
			}
			if g.got[k].accepted() {
				slices.Sort(g.got[k].Used)
				j.also(g.got[k].Used)
				continue
			}
			f, event := unexplainedLife(j.Record, rec, int64(g.got[k].Got))
			// A tolerance of the rules is 1 s. A lab that stalls longer proves nothing.
			if j.Record.Stall > Hard/2 {
				f.Verdict = Undecided
				f.Text += fmt.Sprintf(" (the lab itself stalled for %v)", j.Record.Stall.Round(time.Millisecond))
			}
			j.add(f)
			j.Unmet = event + 1
			if j.Layer == "limits" && len(j.Rules()) > 1 {
				j.Layer = "order, limits"
			} else {
				j.Layer = "order"
			}
			if rank(f.Verdict) > rank(j.Verdict) {
				j.Verdict = f.Verdict
			}
		}
	}
	return out, nil
}

// unexplainedLife names the rule for what was due at the last moment that a
// behaviour of the model reached.
func unexplainedLife(rec *Record, r lifeRecording, at int64) (Finding, int) {
	f := Finding{Verdict: Rejected, At: time.Duration(at) * unit}
	var it *item
	for i := range r.items {
		if r.items[i].at == at && (it == nil || it.what == "ok" || it.what == "refused") {
			it = &r.items[i]
		}
	}
	// What the record says about the time before.
	var failures, voids, successes int // since the last success
	var rejected, configured string
	var ended, opened, granted time.Duration
	var asking, lastProof int64
	var due, badAnswer, lastArrival, proved, pause time.Duration
	var newest string  // the TGT that was granted last
	var service string // and the service ticket
	var serviceEnd time.Duration
	var refused bool   // the KDC has refused the newest TGT
	var unreached bool // the last failure found no KDC
	came := map[int64]time.Duration{}
	var proofs, all int // sendings that count, and with the accepted ones
	var declined bool   // the last answer refused a renewal, and nothing has followed
	waiting := map[int64]bool{}
	sent, denied, plain := map[int64]int{}, map[int64]int{}, map[int64]bool{}
	configured = rec.Scenario.First
	limit := len(rec.Events)
	if it != nil {
		limit = it.event
	} else if i := slices.IndexFunc(rec.Events, func(e Event) bool { return int64(e.T/unit)+1 > at }); i > 0 {
		limit = i // what came later says nothing about this moment
	}
	settled := map[int64]bool{}
	for _, e := range rec.Events[:limit] {
		switch e.Kind {
		case EvArrive:
			lastArrival, waiting[e.Num], plain[e.Num], came[e.Num] = e.T, true, e.plain(), e.T
		case EvLeave:
			delete(waiting, e.Num)
		case EvToken:
			sent[e.Num]++
		case EvDeny:
			denied[e.Num]++
		case EvFile:
			configured = e.Text
		case EvAsked:
			asking, declined = e.Num, false
			if strings.HasPrefix(e.Text, "proof") && rec.Tries > 0 {
				if e.T > pause {
					proofs, all = 0, 0
				}
				proofs, all = proofs+1, all+1
				pause = e.T + LimitZ
			}
			if strings.HasPrefix(e.Text, "proof") {
				lastProof, proved = e.Num, e.T
			}
		case EvSaid, EvLost:
			if e.Num == asking {
				asking = 0
			}
			declined = e.Text == "decline"
			if e.Due != 0 {
				due, newest, refused = e.Due, e.Ticket, false
			}
			if e.Kind == EvLost || isBad(e.Text) {
				badAnswer = e.T
			}
			switch e.Text {
			case "20", "31", "32", "44":
				refused = true
			case "24":
				if e.Kind == EvSaid && e.Num == lastProof {
					rejected = strings.Fields(rec.asked(e.Num))[1]
				}
			case "accept":
				if e.Kind == EvSaid {
					rejected, proofs, proved = "", proofs-1, 0
				}
			case "service":
				if e.Kind == EvSaid {
					failures, voids, opened, granted, service, serviceEnd = 0, 0, 0, e.T, e.Ticket, e.End
					successes++
				}
			}
		case EvHead:
			delete(waiting, connNumber(e.Conn))
			if !fromLab(e) && !settled[connNumber(e.Conn)] {
				settled[connNumber(e.Conn)] = true
				alone := rec.between(EvAsked, max(ended, granted), e.T) == 0
				unreached = alone && opened == 0 && rec.unreachable(max(ended, came[connNumber(e.Conn)]), e.T)
				if alone && !unreached {
					voids++
				} else {
					failures++
					if failures >= rec.Scenario.Threshold {
						opened = e.T
					}
				}
				ended = e.T
			}
		}
	}
	open := opened != 0 && f.At < opened+LimitCB
	old := due != 0 && f.At > due-time.Second
	spent := rec.Tries > 0 && proofs >= rec.Tries
	if it == nil && declined {
		f.Rule, f.Text = "BREAKER-6", unexplainedText+"the KDC has declined the renewal, and no login follows"
		return f, limit - 1
	}
	if it == nil && !open && (old || len(denied) > 0) {
		f.Rule, f.Text = "BREAKER-6", "a request has found an old TGT, and no message to the KDC follows"
		if !old {
			f.Rule, f.Text = "BREAKER-16", "a 407 asks for a new service ticket, and no message to the KDC follows"
		}
		f.Text = unexplainedText + f.Text
		return f, limit - 1
	}
	// BREAKER-6 (e) and 10 (d): the request that finds a held ticket is not in the refresh.
	if it != nil && it.what != "refused" && granted != 0 && service != "" {
		young := serviceEnd - (serviceEnd-granted)/6
		for i := range waiting {
			if came[i] > granted && came[i] < young && denied[i] == 0 && sent[i] == 0 && rec.between(EvAsked, came[i], f.At) > 0 &&
				(it.what == "ok" && it.i == i || rec.never(i)) {
				f.Rule, f.Text = "BREAKER-6", unexplainedText+"a request waits for a refresh although a service ticket is held"
				return f, it.event
			}
		}
	}
	if it == nil && opened != 0 && lastArrival > opened && lastArrival < opened+LimitCB && len(waiting) > 0 {
		f.Rule, f.Text = "BREAKER-9", unexplainedText+"a request that came while the breaker was open is not refused"
		return f, limit - 1
	}
	if it == nil {
		f.Rule = "BREAKER-3"
		f.Text = unexplainedText + "an attempt or a request is over its limit at this moment"
		return f, limit - 1
	}
	switch it.what {
	case "as", "proof":
		value := configured
		if it.value != "" {
			value = it.value
		}
		switch {
		case value == "empty" || value == "gone":
			f.Rule, f.Text = "BREAKER-8", "a missing password with no usable TGT must end the attempt as a void"
		case value == rejected:
			f.Rule, f.Text = "BREAKER-5", "a login with the password that the KDC has rejected"
		case spent:
			f.Rule, f.Text = "BREAKER-15", fmt.Sprintf("a login after %d proofs that the KDC did not accept, M is %d", proofs, rec.Tries)
		case open && unreached:
			f.Rule, f.Text = "BREAKER-8", "a login although an attempt that reached no KDC was the failure that opens the breaker"
		case open:
			f.Rule, f.Text = "BREAKER-9", "a login while the breaker is open"
		case opened != 0 && lastArrival > opened && lastArrival < opened+LimitCB:
			f.Rule, f.Text = "BREAKER-9", "a login for a request that came while the breaker was open"
		case it.what == "proof" && value != configured:
			f.Rule, f.Text = "BREAKER-4", "a proof from a password that the file no longer holds"
		case it.what == "proof":
			f.Rule, f.Text = "BREAKER-4", "a proof that its attempt may not make"
		case len(waiting) == 1 && proved > max(ended, granted, lastArrival):
			f.Rule, f.Text = "BREAKER-4", "another login in an attempt that has made its proof"
		case asking != 0:
			f.Rule, f.Text = "BREAKER-1", "a second attempt beside the first"
		case len(waiting) == 0:
			f.Rule, f.Text = "BREAKER-6", "a login that no request has caused"
		case badAnswer > lastArrival:
			f.Rule, f.Text = "BREAKER-2", "another login for requests whose attempt has failed"
		case successes > 0:
			f.Rule, f.Text = "BREAKER-6", "a login although a ticket is held"
		case newest != "" && !old && !refused:
			f.Rule, f.Text = "BREAKER-6", "a login although the TGT that is held is not due"
		default:
			f.Rule, f.Text = "BREAKER-1", "a login that no attempt allows now"
		}
	case "tgs", "renew":
		f.Rule, f.Text = "BREAKER-7", "a ticket is presented that may not be used now"
		switch ticket := rec.Events[it.event].Ticket; {
		case open:
			f.Rule, f.Text = "BREAKER-9", "a request to the KDC while the breaker is open"
		case len(waiting) == 0 && rec.Events[it.event].T > lastArrival+2*time.Second:
			f.Rule, f.Text = "BREAKER-6", "a message to the KDC that no request has caused"
		case newest != "" && ticket != newest:
			f.Text = "a TGT is presented that a newer one has replaced"
		case it.what == "renew" && !old:
			f.Rule, f.Text = "BREAKER-6", "a TGT is renewed that is not due"
		case old && it.what == "tgs":
			f.Rule, f.Text = "BREAKER-6", "an old TGT is used although a renewal or a login could replace it"
		case len(denied) > 0 && successes > 0:
			f.Rule, f.Text = "BREAKER-16", "a further request for a service ticket that no 407 allows now"
		case successes > 0:
			f.Rule, f.Text = "BREAKER-10", "a request for a service ticket although one is held"
		}
	case "refused":
		switch {
		case denied[it.i] == 1 && !plain[it.i]:
			f.Rule, f.Text = "BREAKER-16", "a CONNECT that has met one 407 is refused without a second try"
		case rec.Tries > 0 && pause != 0 && f.At > pause && failures < rec.Scenario.Threshold:
			f.Rule, f.Text = "BREAKER-15", "a refusal after the pause for proofs"
		case granted != 0 && ended < granted:
			f.Rule, f.Text = "BREAKER-2", "a refusal although the KDC has granted a ticket"
		case rec.Tries > 0 && all >= rec.Tries && proofs < all && f.At < pause:
			f.Rule, f.Text = "BREAKER-15", fmt.Sprintf("a refusal after %d proofs, of which the KDC has accepted %d, M is %d", all, all-proofs, rec.Tries)
		case opened != 0 && failures >= rec.Scenario.Threshold && f.At >= opened+LimitCB:
			f.Rule, f.Text = "BREAKER-9", "a refusal after the breaker has closed"
		case failures < rec.Scenario.Threshold && voids > 0:
			f.Rule, f.Text = "BREAKER-8", fmt.Sprintf("a refusal without an attempt after %d failures, N is %d. So attempts that sent nothing or refusals have opened the breaker", failures, rec.Scenario.Threshold)
		case failures < rec.Scenario.Threshold && ended != 0:
			f.Rule, f.Text = "BREAKER-9", fmt.Sprintf("a refusal without an attempt after %d failures, N is %d", failures, rec.Scenario.Threshold)
		default:
			f.Rule, f.Text = "BREAKER-1", "a refusal although nothing forbids an attempt"
		}
	case "ok":
		if ticket := rec.Events[it.event].Ticket; ticket != "" && service != "" && ticket != service {
			f.Rule, f.Text = "BREAKER-10", unexplainedText+"a request is forwarded with a service ticket that a newer one has replaced"
			return f, it.event
		}
		if serviceEnd != 0 && f.At > serviceEnd {
			f.Rule, f.Text = "BREAKER-10", unexplainedText+"a request is forwarded with a service ticket that has ended"
			return f, it.event
		}
		if sent[it.i] > 0 {
			f.Rule, f.Text = "BREAKER-16", unexplainedText+"a request is sent again, but not in the way that a 407 allows"
			return f, it.event
		}
		f.Rule, f.Text = "BREAKER-2", "a request is forwarded without a ticket that the KDC has granted"
		if granted != 0 {
			f.Text = "a request is forwarded more than 1 s after its ticket was there, or without one"
		}
	}
	f.Text = unexplainedText + f.Text
	return f, it.event
}

// never says that request i does not reach the upstream proxy.
func (r *Record) never(i int64) bool {
	return !slices.ContainsFunc(r.Events, func(e Event) bool { return e.Kind == EvToken && e.Num == i })
}

// asked returns the text of a KDC exchange.
func (r *Record) asked(x int64) string {
	for _, e := range r.Events {
		if e.Kind == EvAsked && e.Num == x {
			return e.Text
		}
	}
	return "? ?"
}

// breakerLimits judges what needs no model: that every request gets one answer,
// what the answer says, and that no token is a repetition.
func breakerLimits(rec *Record) []Finding {
	var out []Finding
	bad := func(rule, text string, at time.Duration) {
		out = append(out, Finding{Rule: rule, Verdict: Rejected, Text: text, At: at})
	}
	arrived, over, tokens, seen := map[int64]time.Duration{}, map[int64]bool{}, map[string]int64{}, map[int64]int{}
	plain, denied := map[int64]bool{}, map[int64]int{}
	type held struct {
		ticket string
		at     time.Duration
	}
	var granted []held // service tickets
	tickets := map[string]bool{}
	var refused time.Duration // the last refusal
	read := map[int64]bool{}
	for _, e := range rec.Events {
		if e.Kind == EvRead {
			read[e.Num] = true
		}
	}
	for _, e := range rec.Events {
		switch e.Kind {
		case EvArrive:
			arrived[e.Num], plain[e.Num] = e.T, e.plain()
		case EvSaid:
			if e.Text == "service" && read[e.Num] && !tickets[e.Ticket] {
				tickets[e.Ticket] = true
				granted = append(granted, held{e.Ticket, e.T})
			}
			if e.Ticket != "" && e.End < e.T {
				out = append(out, Finding{Verdict: ToolError, Text: "the KDC of the lab grants a ticket that has ended", At: e.T})
			}
		case EvDeny:
			denied[e.Num]++
		case EvLeave:
			over[e.Num] = true
		case EvAsked:
			if strings.Contains(e.Text, "unknown") || e.Text == "?" {
				out = append(out, Finding{Verdict: ToolError, Text: "the lab cannot read a message to the KDC: " + e.Text, At: e.T})
			}
		case EvBad:
			if e.Conn == "u" {
				bad("BREAKER-12", e.Text, e.T)
			} else {
				out = append(out, Finding{Verdict: ToolError, Text: e.Text, At: e.T})
			}
		case EvToken:
			seen[e.Num]++
			if n := seen[e.Num]; n > 2 || n > 1 && plain[e.Num] {
				bad("BREAKER-16", fmt.Sprintf("%s is sent %d times", map[bool]string{true: "a request that is no CONNECT", false: "a CONNECT"}[plain[e.Num]], n), e.T)
			}
			// A newer ticket replaces the old one.
			for i, h := range granted {
				if h.ticket == e.Ticket && i+1 < len(granted) && e.T > granted[i+1].at+time.Second {
					bad("BREAKER-10", "a request is forwarded with a service ticket that a newer one has replaced", e.T)
				}
			}
			if by, twice := tokens[e.Text]; twice {
				bad("BREAKER-11", fmt.Sprintf("requests %d and %d carry one authenticator", by, e.Num), e.T)
			}
			tokens[e.Text] = e.Num
		case EvReset:
			over[e.Num] = true
			f := Finding{Rule: "BREAKER-2", Verdict: Rejected, Text: "a request gets no answer", At: e.T}
			// It may wait in a further attempt, which its KDC messages show.
			if e.T > arrived[e.Num]+LimitL && refused > arrived[e.Num] && rec.between(EvAsked, refused-Soft, e.T) > 0 {
				f.Known = "burst-attempts"
			}
			out = append(out, f)
		case EvHead:
			i := connNumber(e.Conn)
			over[i] = true
			if fromLab(e) {
				if e.Num == 407 {
					bad("BREAKER-12", "the 407 of the upstream proxy reaches the client", e.T)
				}
				continue
			}
			late := e.Num == 504 && rec.Scenario.Setup && !plain[i]
			first := e.T0
			if first == 0 {
				first = e.T
			}
			if late && first < arrived[i]+LimitS-Soft {
				bad("BREAKER-13", "a 504 before S has passed", first)
			}
			if !late && seen[i] > denied[i] {
				bad("BREAKER-12", "a request that was refused has reached the upstream proxy", e.T)
			}
			refused = e.T
			out = append(out, refusalText(e, denied[i] > 0, late)...)
		}
	}
	end := rec.Events[len(rec.Events)-1].T
	for i := int64(1); i <= maxClients; i++ {
		if t, ok := arrived[i]; ok && !over[i] {
			f := Finding{Rule: "BREAKER-2", Verdict: Undecided, Text: "a request has waited for L without an answer", At: t}
			if end > t+LimitL+time.Second {
				f.Verdict = Rejected
			}
			out = append(out, f)
		}
	}
	return out
}

// isBad says that an answer of the KDC ends an attempt or changes its way.
func isBad(text string) bool {
	_, err := strconv.Atoi(text)
	return err == nil && text != "25" || text == "error" || text == "named" || text == "decline"
}

// patience is how long the proxy has waited in these lives for an answer that it
// has then read, for each kind of message.
func patience(recs []*Record) map[string]time.Duration {
	out := map[string]time.Duration{}
	for _, rec := range recs {
		if rec == nil || rec.Void != "" {
			continue
		}
		type exchange struct {
			kind        string
			asked, said time.Duration
		}
		open := map[int64]*exchange{}
		for _, e := range rec.Events {
			switch x := open[e.Num]; {
			case e.Kind == EvAsked:
				kind, _, _ := strings.Cut(e.Text, " ")
				open[e.Num] = &exchange{kind: kind, asked: e.T}
			case x == nil:
			case e.Kind == EvSaid:
				x.said = e.T
			case e.Kind == EvRead && x.said != 0:
				out[x.kind] = max(out[x.kind], x.said-x.asked)
			}
		}
	}
	return out
}

// tooSoon finds an attempt that has ended although its KDC had only given good
// answers and still owed one. BREAKER-3 allows that after a time that the proxy
// chooses. So the whole attempt must have been shorter, by half a second, than
// the wait for one answer of the same kind in another life of this run. The end
// shows in the refusal of a request that was in the attempt before its last
// message. Whatever else could be the reason of a refusal silences the check.
func tooSoon(rec *Record, longest map[string]time.Duration) *Finding {
	const margin = 500 * time.Millisecond
	if rec.Stall > Hard/2 {
		return nil
	}
	var began, asked time.Duration
	var kind string
	arrived, sent := map[int64]time.Duration{}, map[int64]bool{}
	x := int64(0) // the last message, while it has no answer
	for _, e := range rec.Events {
		switch e.Kind {
		case EvFile, EvNet, EvLost:
			return nil
		case EvArrive:
			arrived[e.Num] = e.T
		case EvToken:
			sent[e.Num] = true
		case EvAsked:
			if began == 0 {
				began = e.T
			}
			kind, _, _ = strings.Cut(e.Text, " ")
			x, asked = e.Num, e.T
		case EvSaid:
			if isBad(e.Text) {
				return nil
			}
			if e.Num == x {
				x = 0
			}
			if e.Text == "service" {
				began = 0
			}
		case EvHead:
			i := connNumber(e.Conn)
			if fromLab(e) || e.Num == 504 || sent[i] {
				continue
			}
			if x == 0 || arrived[i] > asked || e.T-began+margin > longest[kind] {
				return nil
			}
			return &Finding{Rule: "BREAKER-3", Verdict: Rejected, At: e.T, Text: fmt.Sprintf(
				"an attempt ends %v after its message to a KDC that works, but the proxy waits %v for such an answer in another life of this run",
				(e.T - asked).Round(time.Millisecond), longest[kind].Round(time.Millisecond))}
		}
	}
	return nil
}

// refusalText judges the answer to a refused request (BREAKER-12 to 14). Until
// the next major version it is the same for each cause. Only the 504 of S has
// another status, and late says that it is one.
func refusalText(e Event, met407, late bool) []Finding {
	var out []Finding
	bad := func(rule, text string) {
		out = append(out, Finding{Rule: rule, Verdict: Rejected, Text: text, At: e.T})
	}
	h, _, _ := finalAnswer(e.Text)
	if h.status/100 != 5 {
		bad("BREAKER-12", fmt.Sprintf("a missing credential is answered with %d", h.status))
	}
	if len(h.fields.Values("Proxy-Authenticate")) != 0 {
		bad("BREAKER-12", "the client is asked to authenticate")
	}
	p := h.proxyStatus()
	kind := "proxy_internal_error"
	if !met407 && !late && h.status == 500 {
		kind = "proxy_configuration_error"
	}
	switch {
	case late && h.status != 504, !late && met407 && h.status != 502, !late && !met407 && h.status != 500 && h.status != 503:
		bad("BREAKER-13", fmt.Sprintf("wrong refusal status %d", h.status))
	case p.cause != kind || len(p.before) != 0:
		bad("BREAKER-13", "want one Proxy-Status with error="+kind+", got "+p.last)
	case !late && (met407 && p.received != "407" || !met407 && p.received != ""):
		bad("BREAKER-13", "the error is wrong about a 407: "+p.last)
	}
	retry := h.fields.Values("Retry-After")
	if h.status == 503 && !met407 && !late {
		n, err := strconv.ParseUint(h.fields.Get("Retry-After"), 10, 63)
		if len(retry) != 1 || err != nil || n == 0 {
			bad("BREAKER-13", "a 503 needs one positive Retry-After in seconds")
		}
	} else if len(retry) != 0 {
		bad("BREAKER-13", "unexpected Retry-After")
	}
	return append(out, markers(e)...)
}

var escapedOctet = regexp.MustCompile(`%[0-9a-fA-F]{2}`)

// Markers can cross chunk boundaries. Keep the wire text too, including
// the reason phrase, interim fields and trailers.
func markers(e Event) []Finding {
	var out []Finding
	raw := e.Text
	h, content, _ := finalAnswer(raw)
	if b := newBody(h); b.framing == "chunks" {
		raw += "\n" + string(b.take([]byte(content)))
	}
	// An unrelated literal percent sign must not prevent decoding.
	decoded := escapedOctet.ReplaceAllStringFunc(raw, func(v string) string {
		s, _ := url.PathUnescape(v)
		return s
	})
	for name, secret := range secrets {
		for _, form := range []string{secret, base64.StdEncoding.EncodeToString([]byte(secret))} {
			if strings.Contains(raw, form) || strings.Contains(decoded, form) {
				out = append(out, Finding{Rule: "BREAKER-14", Verdict: Rejected, Text: "the answer shows " + name, At: e.T})
				break
			}
		}
	}
	return out
}

// secrets are the marks that no client may see. They are the values of the
// disposable KDC in internal/env.
var secrets = map[string]string{
	"the right password": "correct-horse-1", "a wrong password": "battery-staple-2",
	"the user": "alice", "the realm": "TEST.LOCAL", "the text of the KDC": markText,
	"the path of the password file": "password.txt", "the Kerberos configuration": "krb5.conf",
}

// BreakerStates are the interesting states of the area breaker.
var BreakerStates = []string{
	"a request joins an attempt", "a client leaves during an attempt", "the password is rejected", "a refusal without a login after a rejection",
	"a new password after a rejection", "the file changes during an attempt", "the password is missing", "an answer to a proof is lost",
	"the KDC refuses the TGT", "the breaker opens", "a request from 1 s to 0.1 s before C", "a request within 1 s of a closing", "a probe after C",
	"a probe succeeds", "a request from a held ticket", "an attempt of more than 5 s",
	"a burst meets a failing KDC", "the proofs are used up", "a request while the proofs are used up", "a proof after the pause",
	"a request while the TGT is due", "a refresh beside a held ticket", "a TGT is renewed", "a login replaces a TGT", "a request after the old TGT has ended",
	"a 407 to a CONNECT", "a 407 to another request", "a second CONNECT", "two 407 to one CONNECT", "a new service ticket after a 407", "a 407 within C of a refresh",
	"more than N requests without a password", "S passes during an attempt",
	"the KDC gives no answer to a login or a renewal", "the attempt goes on after that",
	"no KDC can be reached", "an attempt finds a KDC that comes back",
}

func breakerCoverage(rec *Record) map[string]bool {
	out := map[string]bool{}
	promiseCoverage(rec, out)
	var asked, failures int
	var open, began, granted time.Duration
	var rejected, probing, missed, back bool
	busy := map[int64]bool{}
	silent := false // the last message had no answer, and nobody was refused since
	for _, e := range rec.Events {
		switch e.Kind {
		case EvArrive:
			if len(busy) > 0 {
				out["a request joins an attempt"] = true
			}
			if len(busy) == 0 {
				began, asked = e.T, 0
			}
			busy[e.Num] = true
			if granted != 0 {
				out["a request from a held ticket"] = true
			}
			if open != 0 {
				switch d := e.T - open; {
				case d > time.Second && d < LimitCB-100*time.Millisecond:
					out["a request from 1 s to 0.1 s before C"] = true
				case d >= LimitCB-100*time.Millisecond && d < LimitCB+time.Second:
					out["a request within 1 s of a closing"] = true
				}
				probing = e.T > open+LimitCB
			}
		case EvLeave:
			out["a client leaves during an attempt"] = true
			delete(busy, e.Num)
		case EvFile:
			if len(busy) > 0 {
				out["the file changes during an attempt"] = true
			}
			if rejected && e.Text == "right" {
				out["a new password after a rejection"] = true
			}
			if e.Text == "empty" || e.Text == "gone" {
				out["the password is missing"] = true
			}
		case EvNet:
			if missed = e.Text == "down"; missed {
				out["no KDC can be reached"] = true
			} else if len(busy) > 0 {
				back = true
			}
		case EvAsked:
			if back {
				out["an attempt finds a KDC that comes back"] = true
			}
			back = false
			asked++
			// The next attempt could begin with a TGS request too, but not with a proof.
			if silent {
				out["the attempt goes on after that"] = true
			}
			silent = false
			if probing {
				out["a probe after C"] = true
			}
		case EvLost:
			if rec.asked(e.Num) != "tgs" {
				silent = true
				out["the KDC gives no answer to a login or a renewal"] = true
			}
			if strings.HasPrefix(rec.asked(e.Num), "proof") {
				out["an answer to a proof is lost"] = true
			}
		case EvSaid:
			switch e.Text {
			case "24":
				rejected = true
				out["the password is rejected"] = true
			case "20", "31", "32", "44":
				out["the KDC refuses the TGT"] = true
			case "service":
				granted, failures, open, rejected = e.T, 0, 0, false
				if probing {
					out["a probe succeeds"] = true
				}
			}
		case EvHead:
			delete(busy, connNumber(e.Conn))
			if fromLab(e) {
				continue
			}
			silent, back = false, false
			if missed {
				asked++ // it is a failure too
			}
			if e.T-began > 5*time.Second {
				out["an attempt of more than 5 s"] = true
			}
			if asked == 0 && rejected {
				out["a refusal without a login after a rejection"] = true
			}
			if asked > 0 {
				asked = 0
				failures++
				if failures >= rec.Scenario.Threshold {
					open, probing = e.T, false
					out["the breaker opens"] = true
				}
			}
		}
	}
	if rec.Scenario.First == "empty" {
		out["the password is missing"] = true
	}
	return out
}

// promiseCoverage names the states of the promises that a life has reached.
func promiseCoverage(rec *Record, out map[string]bool) {
	var due, end, pause, denied, refreshed time.Duration
	proofs, voids := 0, 0
	missing := rec.Scenario.First == "empty" || rec.Scenario.First == "gone"
	plain, sent, met := map[int64]bool{}, map[int64]int{}, map[int64]int{}
	waiting := map[int64]bool{}
	for _, e := range rec.Events {
		spent := rec.Tries > 0 && proofs >= rec.Tries
		switch e.Kind {
		case EvArrive:
			plain[e.Num], waiting[e.Num] = e.plain(), true
			if spent && e.T < pause {
				out["a request while the proofs are used up"] = true
			}
			if due != 0 && e.T > due && e.T < end {
				out["a request while the TGT is due"] = true
			}
			if end != 0 && e.T > end {
				out["a request after the old TGT has ended"] = true
			}
		case EvFile:
			missing = e.Text == "empty" || e.Text == "gone"
		case EvAsked:
			if strings.HasPrefix(e.Text, "proof") {
				if spent && e.T > pause {
					out["a proof after the pause"] = true
					proofs = 0
				}
				proofs++
				if rec.Tries > 0 && proofs >= rec.Tries {
					out["the proofs are used up"] = true
				}
				pause = e.T + LimitZ
			}
			if end != 0 && e.T < end && len(waiting) == 0 {
				out["a refresh beside a held ticket"] = true
			}
		case EvSaid:
			switch e.Text {
			case "accept":
				proofs--
				if due != 0 && e.T > due {
					out["a login replaces a TGT"] = true
				}
			case "renewed":
				out["a TGT is renewed"] = true
			case "service":
				if denied != 0 {
					out["a new service ticket after a 407"] = true
					refreshed = e.T
				}
			case "18", "37", "23", "60", "7", "error", "named":
				if len(waiting) > 1 {
					out["a burst meets a failing KDC"] = true
				}
			}
			if e.Due != 0 && e.End < 24*time.Hour/2 {
				due, end = e.Due, e.End
			}
		case EvToken:
			if sent[e.Num]++; sent[e.Num] > 1 {
				out["a second CONNECT"] = true
			}
		case EvDeny:
			denied = e.T
			if met[e.Num]++; met[e.Num] > 1 {
				out["two 407 to one CONNECT"] = true
			}
			out[map[bool]string{true: "a 407 to another request", false: "a 407 to a CONNECT"}[plain[e.Num]]] = true
			if refreshed != 0 && e.T < refreshed+LimitCB {
				out["a 407 within C of a refresh"] = true
			}
		case EvLeave:
			delete(waiting, e.Num)
		case EvHead:
			delete(waiting, connNumber(e.Conn))
			if e.Num == 504 && rec.Scenario.Setup {
				out["S passes during an attempt"] = true
			}
			if missing && !fromLab(e) {
				if voids++; voids > rec.Scenario.Threshold {
					out["more than N requests without a password"] = true
				}
			}
		}
	}
}
