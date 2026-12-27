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

// lifeRecording is one life of a proxy for TLC.
type lifeRecording struct {
	n     int
	last  int64
	arr   [maxClients]int64
	evs   []string
	files []string
	ex    []string
	out   []string
	count bool // refusals count as failures
	items []item
}

// values are the names of the passwords in Breaker.tla, whose file holds P at first.
var values = map[string]string{"right": "P", "wrong": "Q", "empty": "empty", "gone": "unreadable"}

func abstractLife(rec *Record) lifeRecording {
	out := lifeRecording{n: rec.Scenario.Threshold}
	at := func(t time.Duration) int64 { return int64(t/unit) + 1 }
	if f := rec.Scenario.First; f != "right" {
		out.files = append(out.files, fmt.Sprintf(`[v |-> %q, t |-> 0, slack |-> 0]`, values[f]))
	}
	type fate struct {
		kind string
		t    int64
	}
	fates := map[int64]fate{}
	last, bodies := "", map[string]bool{}
	read := map[int64]bool{}
	for _, e := range rec.Events {
		if e.Kind == EvRead {
			read[e.Num] = true
		}
	}
	for n, e := range rec.Events {
		t := at(e.T)
		switch e.Kind {
		case EvArrive:
			out.arr[e.Num-1] = t
		case EvLeave:
			out.evs = append(out.evs, fmt.Sprintf(`[k |-> "leave", i |-> %d, t |-> %d]`, e.Num, t))
		case EvSaid:
			out.evs = append(out.evs, fmt.Sprintf(`[k |-> "answer", c |-> %q, x |-> %d, t |-> %d, read |-> %s]`,
				e.Text, e.Num, t, yes(read[e.Num])))
		case EvFile:
			out.files = append(out.files, fmt.Sprintf(`[v |-> %q, t |-> %d, slack |-> 10000]`, values[e.Text], t))
		case EvAsked:
			kind, proof, _ := strings.Cut(e.Text, " ")
			value, _, _ := strings.Cut(proof, " ")
			out.ex = append(out.ex, fmt.Sprintf(`[k |-> %q, v |-> %q, t |-> %d, again |-> %s, read |-> %s]`,
				kind, values[value], t, yes(proof != "" && proof == last || proof == "" && e.ID != "" && bodies[e.ID]), yes(read[e.Num])))
			if proof != "" {
				last = proof
			}
			bodies[e.ID] = true
			out.items = append(out.items, item{t, kind, e.Num, value, n})
		case EvToken:
			if fates[e.Num].kind == "" {
				fates[e.Num] = fate{"ok", t}
				out.items = append(out.items, item{t, "ok", e.Num, "", n})
			}
		case EvHead:
			i := connNumber(e.Conn)
			if e.T0 != 0 {
				t = at(e.T0)
			}
			if fates[i].kind == "" {
				kind := "refused"
				if fromLab(e) {
					kind = "ok"
				}
				fates[i] = fate{kind, t}
				out.items = append(out.items, item{t, kind, i, "", n})
			}
		}
	}
	if n := len(rec.Events); n > 0 {
		out.last = at(rec.Events[n-1].T)
	}
	for i := int64(1); i <= maxClients; i++ {
		f := fates[i]
		if f.kind == "" {
			f.kind = "none"
		}
		out.out = append(out.out, fmt.Sprintf(`[k |-> %q, t |-> %d]`, f.kind, f.t))
	}
	return out
}

func yes(v bool) string { return strings.ToUpper(strconv.FormatBool(v)) }

func connNumber(name string) int64 {
	n, _ := strconv.ParseInt(strings.TrimLeft(name, "cuk"), 10, 64)
	return n
}

// fromLab reports whether an answer comes from the lab's upstream proxy.
func fromLab(e Event) bool { return parseHead(headOf(e.Text)).fields.Get("X-Lab") != "" }

func headOf(raw string) string {
	head, _, _ := strings.Cut(raw, "\r\n\r\n")
	return head
}

func (r lifeRecording) tla() string {
	list := func(l []string) string { return "<<" + strings.Join(l, ",\n   ") + ">>" }
	return fmt.Sprintf("[count |-> %s, last |-> %d, arr |-> <<%s>>,\n  evs |-> %s,\n  files |-> %s,\n  ex |-> %s,\n  out |-> %s]",
		yes(r.count), r.last, strings.Trim(strings.ReplaceAll(fmt.Sprint(r.arr), " ", ","), "[]"), list(r.evs), list(r.files), list(r.ex), list(r.out))
}

const breakerConfig = `SPECIFICATION TraceSpec
CONSTANTS
  N = %d
  C = %d
  L = %d
  W = %d
  Clients = %d
  Sec = %d
  Soon = %d
  Horizon = 0
  Holds = %s
  Mode = "password"
  Live = FALSE
  Fault = "none"
  Menu <- Steps
  Kdcs <- OneKdc
  Plan <- NoPlan
  Life <- BigLife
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
	wide   = window{10000, 1000}
)

// ExplainLives judges recordings that share N and the choice to hold tickets.
// If counts is set, it says which lives fit only if a refusal counts as a failure.
func (t *TLC) ExplainLives(ctx context.Context, n int, holds, counts bool, last window, recs []lifeRecording) (got []explained, counted []bool, err error) {
	got, err = t.explainLives(ctx, n, holds, narrow, recs)
	counted = make([]bool, len(recs))
	if err != nil {
		return nil, nil, err
	}
	var rest []lifeRecording
	var owner []int
	for i, e := range got {
		if e.accepted() {
			continue
		}
		rest, owner = append(rest, recs[i]), append(owner, i)
		if counts {
			r := recs[i]
			r.count = true
			rest, owner = append(rest, r), append(owner, i)
		}
	}
	if len(rest) == 0 {
		return got, counted, nil
	}
	again, err := t.explainLives(ctx, n, holds, last, rest)
	if err != nil {
		return nil, nil, err
	}
	for k, e := range again {
		if rest[k].count {
			counted[owner[k]] = e.accepted() && !got[owner[k]].accepted()
		} else {
			got[owner[k]] = e
		}
	}
	return got, counted, nil
}

func (t *TLC) explainLives(ctx context.Context, n int, holds bool, w window, recs []lifeRecording) ([]explained, error) {
	good, bad := plantedLives()
	list := append([]lifeRecording{abstractLife(good), abstractLife(bad)}, recs...)
	cfg := fmt.Sprintf(breakerConfig, n, int64(LimitCB/unit), int64(LimitL/unit), int64(LimitW/unit), maxClients, w.sec, w.soon, yes(holds))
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
	{ID: "credential-502", Rule: "BREAKER-13", Text: "a missing credential is a 502, not a 500 or 503"},
}

func knows(known []Difference, id string) bool {
	return slices.ContainsFunc(known, func(d Difference) bool { return d.ID == id })
}

// JudgeBreaker gives every life a verdict. TLC rejects what it cannot explain in the last window.
func JudgeBreaker(ctx context.Context, tlc *TLC, recs []*Record, known []Difference, last window) ([]*Judgement, error) {
	out := make([]*Judgement, len(recs))
	groups := map[int][]lifeRecording{}
	owner := map[int][]int{}
	holds := true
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
		for _, f := range breakerLimits(r) {
			if f.Known != "" && knows(known, f.Known) {
				if !slices.Contains(j.Known, f.Known) {
					j.Known = append(j.Known, f.Known)
				}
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
		holds = holds && !asksAgain(r)
		rec := abstractLife(r)
		groups[rec.n] = append(groups[rec.n], rec)
		owner[rec.n] = append(owner[rec.n], i)
	}
	type answer struct {
		got     []explained
		counted []bool
	}
	results := map[int]answer{}
	var errs []error
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 2)
	for n, list := range groups {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			got, counted, err := tlc.ExplainLives(ctx, n, holds, knows(known, "breaker-counts-refusals"), last, list)
			mu.Lock()
			defer mu.Unlock()
			results[n] = answer{got, counted}
			if err != nil {
				errs = append(errs, err)
			}
		})
	}
	wg.Wait()
	if len(errs) > 0 {
		return out, errors.Join(errs...)
	}
	for n, res := range results {
		for k, rec := range groups[n] {
			j := out[owner[n][k]]
			if res.got[k].accepted() {
				continue
			}
			if res.counted[k] {
				j.Known = append(j.Known, "breaker-counts-refusals")
				continue
			}
			f, event := unexplainedLife(j.Record, rec, int64(res.got[k].Got))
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

// asksAgain reports whether the proxy asks for a second service ticket, which
// it need not do if it holds the first one.
func asksAgain(rec *Record) bool {
	granted := false
	for _, e := range rec.Events {
		if e.Kind == EvSaid && e.Text == "service" {
			granted = true
		}
		if e.Kind == EvAsked && e.Text == "tgs" && granted {
			return true
		}
	}
	return false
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
	configured = rec.Scenario.First
	limit := len(rec.Events)
	if it != nil {
		limit = it.event
	}
	settled := map[int64]bool{}
	for _, e := range rec.Events[:limit] {
		switch e.Kind {
		case EvFile:
			configured = e.Text
		case EvAsked:
			asking = e.Num
			if strings.HasPrefix(e.Text, "proof") {
				lastProof = e.Num
			}
		case EvSaid, EvLost:
			if e.Num == asking {
				asking = 0
			}
			switch e.Text {
			case "24":
				if e.Kind == EvSaid && e.Num == lastProof {
					rejected = strings.Fields(rec.asked(e.Num))[1]
				}
			case "accept":
				if e.Kind == EvSaid {
					rejected = ""
				}
			case "service":
				if e.Kind == EvSaid {
					failures, voids, opened, granted = 0, 0, 0, e.T
					successes++
				}
			}
		case EvHead:
			if !fromLab(e) && !settled[connNumber(e.Conn)] {
				settled[connNumber(e.Conn)] = true
				if rec.between(EvAsked, ended, e.T) == 0 {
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
			f.Rule, f.Text = "BREAKER-1", "a login although the password is missing"
		case value == rejected:
			f.Rule, f.Text = "BREAKER-5", "a login with the password that the KDC has rejected"
		case open:
			f.Rule, f.Text = "BREAKER-9", "a login while the breaker is open"
		case it.what == "proof" && value != configured:
			f.Rule, f.Text = "BREAKER-4", "a proof from a password that the file no longer holds"
		case it.what == "proof":
			f.Rule, f.Text = "BREAKER-4", "a proof that its attempt may not make"
		case asking != 0:
			f.Rule, f.Text = "BREAKER-1", "a second attempt beside the first"
		case successes > 0:
			f.Rule, f.Text = "BREAKER-6", "a login although a ticket is held"
		default:
			f.Rule, f.Text = "BREAKER-1", "a login that no attempt allows now"
		}
	case "tgs", "renew":
		f.Rule, f.Text = "BREAKER-7", "a ticket is presented that may not be used now"
		if open {
			f.Rule, f.Text = "BREAKER-9", "a request to the KDC while the breaker is open"
		}
	case "refused":
		switch {
		case granted != 0 && ended < granted:
			f.Rule, f.Text = "BREAKER-2", "a refusal although the KDC has granted a ticket"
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
		f.Rule, f.Text = "BREAKER-2", "a request is forwarded without a ticket that the KDC has granted"
		if granted != 0 {
			f.Text = "a request is forwarded more than 1 s after its ticket was there, or without one"
		}
	}
	f.Text = unexplainedText + f.Text
	return f, it.event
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

var (
	// Types that speak of the next hop, which is the upstream proxy and not the KDC.
	blaming = regexp.MustCompile(`error="?(dns_|destination_|connection_|tls_|http_|proxy_loop)`)
	digits  = regexp.MustCompile(`^[0-9]+$`)
)

// breakerLimits judges what needs no model: that every request gets one answer,
// what the answer says, and that no token is a repetition.
func breakerLimits(rec *Record) []Finding {
	var out []Finding
	bad := func(rule, text string, at time.Duration) {
		out = append(out, Finding{Rule: rule, Verdict: Rejected, Text: text, At: at})
	}
	arrived, over, tokens, seen := map[int64]time.Duration{}, map[int64]bool{}, map[string]int64{}, map[int64]bool{}
	for _, e := range rec.Events {
		switch e.Kind {
		case EvArrive:
			arrived[e.Num] = e.T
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
			seen[e.Num] = true
			if by, twice := tokens[e.Text]; twice {
				bad("BREAKER-11", fmt.Sprintf("requests %d and %d carry one authenticator", by, e.Num), e.T)
			}
			tokens[e.Text] = e.Num
		case EvReset:
			over[e.Num] = true
			bad("BREAKER-2", "a request gets no answer", e.T)
		case EvHead:
			i := connNumber(e.Conn)
			over[i] = true
			if fromLab(e) {
				continue
			}
			if seen[i] {
				bad("BREAKER-12", "a request that was refused has reached the upstream proxy", e.T)
			}
			out = append(out, refusalText(rec, e)...)
		}
	}
	end := rec.Events[len(rec.Events)-1].T
	for i := int64(1); i <= maxClients; i++ {
		if t, ok := arrived[i]; ok && !over[i] {
			f := Finding{Rule: "BREAKER-2", Verdict: Undecided, Text: "a request has waited for W without an answer", At: t}
			if end > t+LimitW+time.Second {
				f.Verdict = Rejected
			}
			out = append(out, f)
		}
	}
	return out
}

// refusalText judges the answer to a refused request (BREAKER-12 to 14).
func refusalText(rec *Record, e Event) []Finding {
	var out []Finding
	bad := func(rule, text string) {
		out = append(out, Finding{Rule: rule, Verdict: Rejected, Text: text, At: e.T})
	}
	h := parseHead(headOf(e.Text))
	if h.status/100 != 5 {
		bad("BREAKER-12", fmt.Sprintf("a missing credential is answered with %d", h.status))
	}
	if h.fields.Get("Proxy-Authenticate") != "" {
		bad("BREAKER-12", "the client is asked to authenticate")
	}
	if h.status == 502 {
		out = append(out, Finding{Rule: "BREAKER-13", Verdict: Rejected, Text: "a missing credential is a 502", At: e.T, Known: "credential-502"})
	}
	status := strings.Join(h.fields.Values("Proxy-Status"), ", ")
	if !errorParam.MatchString(status) {
		bad("BREAKER-13", "a refusal has no Proxy-Status with an error")
	} else if blaming.MatchString(status) {
		bad("BREAKER-13", "the error blames the upstream proxy: "+status)
	}
	if after := h.fields.Get("Retry-After"); after != "" {
		n, _ := strconv.Atoi(after)
		if most := int(LimitCB/time.Second) + 1; !digits.MatchString(after) || n < 1 || n > most {
			bad("BREAKER-13", "Retry-After is "+after)
		}
	}
	for name, secret := range secrets {
		for _, form := range []string{secret, base64.StdEncoding.EncodeToString([]byte(secret)), url.QueryEscape(secret)} {
			if strings.Contains(e.Text, form) {
				bad("BREAKER-14", "the answer shows "+name)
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
}

func breakerCoverage(rec *Record) map[string]bool {
	out := map[string]bool{}
	var asked, failures int
	var open, began, granted time.Duration
	var rejected, probing bool
	busy := map[int64]bool{}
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
		case EvAsked:
			asked++
			if probing {
				out["a probe after C"] = true
			}
		case EvLost:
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
