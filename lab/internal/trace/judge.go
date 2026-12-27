package trace

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Judgement is the verdict on one scenario.
type Judgement struct {
	Record   *Record   `json:"record"`
	Verdict  string    `json:"verdict"`
	Layer    string    `json:"layer,omitempty"` // order (TLC) or limits (Go)
	Findings []Finding `json:"findings,omitempty"`
	Known    []string  `json:"known,omitempty"`    // known differences that it needed
	Unmet    int       `json:"unmet,omitempty"`    // index of the event that the model cannot explain, from 1
	Attempts int       `json:"attempts,omitempty"` // runs that a confirmation took
	Again    int       `json:"again,omitempty"`    // of these, runs with the same verdict
}

// Difference is a known gap between the rules and the proxies. Its entry goes
// when the contract changes, see lab/spec/DIFFERENCES.md.
type Difference struct {
	ID, Rule, Text string
	// change returns the recording with the difference taken out, and false if
	// the difference does not touch it.
	change func(*Record, recording) (recording, bool)
}

// Differences are what lab/spec/DIFFERENCES.md names for tunnels, and F, whose
// value the rules only propose.
var Differences = []Difference{
	{
		ID: "tls12-client-end", Rule: "TUNNEL-14",
		Text: "over TLS 1.2 the client's end of sending is passed on to the upstream proxy",
		change: func(rec *Record, r recording) (recording, bool) {
			return without(r, func(o output) bool {
				return rec.Scenario.Link == "tls12" && o.kind == "end" && o.dir == "up" && o.eu && !o.ed && !o.ru && o.rd == 0
			})
		},
	},
	{
		ID: "tls-error-type", Rule: "TUNNEL-6",
		Text: "a failed TLS handshake is called connection_refused",
		change: func(rec *Record, r recording) (recording, bool) {
			if f := rec.Scenario.Far; f != "badcert" && f != "nottls" {
				return r, false
			}
			r.outs = slices.Clone(r.outs)
			for i, o := range r.outs {
				if o.kind == "ref" && o.e == "connection_refused" {
					r.outs[i].e = r.far
					return r, true
				}
			}
			return r, false
		},
	},
	{
		ID: "final-drain", Rule: "TUNNEL-8",
		Text: "after a refusal the client's connection is drained for less than F, which is 5 s as a proposal",
		change: func(rec *Record, r recording) (recording, bool) {
			if r.outs[len(r.outs)-1].kind != "exit" {
				return r, false
			}
			return abstract(rec, shortF), true
		},
	},
}

// shortF is a little less than the shortest drain of the proxies today.
const shortF = 900 * time.Millisecond

func without(r recording, drop func(output) bool) (recording, bool) {
	before := len(r.outs)
	r.outs = slices.DeleteFunc(slices.Clone(r.outs), drop)
	return r, len(r.outs) < before && len(r.outs) > 0
}

func (j *Judgement) add(f Finding) { j.Findings = append(j.Findings, f) }

// Rules lists the rules that the run breaks.
func (j *Judgement) Rules() []string {
	var out []string
	for _, f := range j.Findings {
		if f.Verdict == Rejected {
			out = append(out, f.Rule)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Judge gives every record a verdict. known lists the differences that count
// as known.
func Judge(ctx context.Context, tlc *TLC, recs []*Record, limitF time.Duration, known []Difference) ([]*Judgement, error) {
	out := make([]*Judgement, len(recs))
	type job struct {
		i     int
		known string
		rec   recording
	}
	groups := map[[2]string][]job{}
	for i, r := range recs {
		j := &Judgement{Record: r, Verdict: Accepted}
		out[i] = j
		if r == nil {
			j.Verdict = ToolError
			j.add(Finding{Verdict: ToolError, Text: "the scenario did not run"})
			continue
		}
		if r.Void != "" {
			j.Verdict = ToolError
			j.add(Finding{Verdict: ToolError, Text: r.Void})
			continue
		}
		end := time.Duration(0)
		if n := len(r.Events); n > 0 {
			end = r.Events[n-1].T
		}
		for _, f := range Limits(r, end, limitF) {
			if f.Verdict == Waiting {
				continue // the lab chose not to wait for this clock
			}
			if f.Known != "" && slices.ContainsFunc(known, func(d Difference) bool { return d.ID == f.Known }) {
				j.Known = append(j.Known, f.Known)
				continue
			}
			if f.Verdict == Rejected && r.Stall > Soft/4 && strings.Contains(f.Text, "late") {
				f.Verdict = Undecided
				f.Text += fmt.Sprintf(" (the lab itself stalled for %v)", r.Stall.Round(time.Millisecond))
			}
			if f.Verdict != Accepted {
				j.add(f)
			}
			if rank(f.Verdict) > rank(j.Verdict) {
				j.Verdict, j.Layer = f.Verdict, "limits"
			}
		}
		key := [2]string{r.Scenario.Mode, r.Scenario.Link}
		abs := abstract(r, limitF)
		if len(abs.outs) == 0 {
			continue
		}
		groups[key] = append(groups[key], job{i, "", abs})
		for _, d := range known {
			if d.change == nil {
				continue // of the other area
			}
			if alt, ok := d.change(r, abs); ok {
				groups[key] = append(groups[key], job{i, d.ID, alt})
			}
		}
	}
	type result struct {
		key [2]string
		got []explained
		err error
	}
	results := make(chan result)
	keys := make([][2]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool { return fmt.Sprint(keys[a]) < fmt.Sprint(keys[b]) })
	slots := make(chan struct{}, 2)
	for _, k := range keys {
		go func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			list := make([]recording, len(groups[k]))
			for i, jb := range groups[k] {
				list[i] = jb.rec
			}
			got, err := tlc.Explain(ctx, k[0], k[1], list)
			results <- result{k, got, err}
		}()
	}
	done := map[[2]string]result{}
	for range keys {
		r := <-results
		done[r.key] = r
	}
	for _, k := range keys {
		r := done[k]
		if r.err != nil {
			return out, r.err
		}
		strict, excused := map[int]bool{}, map[int]bool{}
		for i, jb := range groups[k] {
			j := out[jb.i]
			if jb.known != "" {
				if !strict[jb.i] && r.got[i].accepted() {
					j.Known, excused[jb.i] = append(j.Known, jb.known), true
				}
				continue
			}
			strict[jb.i] = r.got[i].accepted()
			if strict[jb.i] {
				continue
			}
			o := jb.rec.outs[r.got[i].Got]
			j.Unmet = o.event + 1
			j.add(unexplained(j.Record, o))
		}
		for _, jb := range groups[k] {
			j := out[jb.i]
			if jb.known != "" || strict[jb.i] {
				continue
			}
			if excused[jb.i] {
				j.Findings = slices.DeleteFunc(j.Findings, func(f Finding) bool { return f.Verdict == Rejected && strings.HasPrefix(f.Text, unexplainedText) })
				j.Unmet = 0
				continue
			}
			j.Verdict = Rejected
			if j.Layer == "limits" && len(j.Rules()) > 0 {
				j.Layer = "order, limits"
			} else {
				j.Layer = "order"
			}
			if j.Findings[len(j.Findings)-1].Verdict == ToolError {
				j.Verdict = ToolError
			}
		}
	}
	return out, nil
}

const unexplainedText = "no behaviour of the model explains: "

// unexplained names the rule that an output breaks when no behaviour of the
// model has it at that place.
func unexplained(rec *Record, o output) Finding {
	tl := newTimeline(rec, rec.Events[len(rec.Events)-1].T)
	open := tl.open() && tl.head.T <= o.at
	// The proxy may close the far side before the client reads the refusal that
	// goes with it. Then the refusal is what has to be explained.
	if (o.kind == "end" || o.kind == "reset") && o.dir == "up" && tl.head != nil && !tl.open() && tl.head.T > o.at {
		o = output{kind: "ref", n: int(tl.head.Num), e: refusalCause(rec, *tl.head), at: tl.head.T}
	}
	reply := ""
	for _, e := range tl.replies {
		if e.Kind == EvReply && e.T < o.at {
			reply = e.Text
		}
	}
	rule := "TUNNEL-4"
	why := ""
	switch o.kind {
	case "conn":
		rule, why = "TUNNEL-4", "a connection that the exchange does not need"
		if o.n > 1 {
			rule, why = "TUNNEL-7", "a further connection without a challenge"
		}
	case "ask":
		rule, why = "TUNNEL-7", fmt.Sprintf("CONNECT number %d without a challenge that allows it", o.n)
	case "ok":
		rule, why = "TUNNEL-4", "a 2xx without an agreement of the far side"
		if reply != "" {
			rule = "TUNNEL-5"
		}
	case "ref":
		rule, why = "TUNNEL-6", fmt.Sprintf("a refusal %d with the cause %q, which did not occur", o.n, o.e)
		if o.e == "?" {
			why = fmt.Sprintf("a refusal %d that names no known cause", o.n)
		}
		if reply != "" && o.e != "remote" {
			rule = "TUNNEL-5"
		}
	case "part", "whole":
		rule, why = "TUNNEL-9", "a refusal that looks "+map[string]string{"part": "longer than what the upstream sent", "whole": "complete and is not"}[o.kind]
	case "arr":
		rule, why = "TUNNEL-11", "payload that the proxy cannot have passed on"
		if o.dir == "up" && !open {
			rule, why = "TUNNEL-10", "client bytes before the commit, or after a refusal"
		}
	case "end", "reset":
		rule, why = "TUNNEL-14", "one side has ended its sending, and the proxy ends the other direction too"
		if !o.eu && !o.ed {
			rule, why = "TUNNEL-16", "the proxy ends a tunnel that no side has ended, and T has not passed"
		} else if o.dir == "up" && o.eu || o.dir == "down" && o.ed {
			why = "the end of sending " + o.dir + " is passed on before the last bytes"
		}
		switch {
		case o.dir == "down" && !open:
			rule, why = "TUNNEL-8", "the client's connection ends without cause or before the refusal is whole"
			if o.e == "cut" {
				rule = "TUNNEL-9"
			}
		case !open:
			rule, why = "TUNNEL-4", "the connection to the far side ends without cause"
		case tl.exit != 0 && tl.exit <= o.at && (o.ru || o.rd != 0):
			rule, why = "TUNNEL-17", "the process ends in the final drain after an abort, before D and before F"
		case o.ru || o.rd != 0:
			rule = "TUNNEL-15"
		case o.s:
			rule = "TUNNEL-17"
		}
	case "exit":
		rule, why = "TUNNEL-17", "the process ends although an exchange goes on and D has not passed"
		switch {
		case tl.head != nil && !tl.open():
			why = "the process ends in the final drain after a refusal, before D and before F"
		case o.ru || o.rd != 0:
			why = "the process ends in the final drain after an abort, before D and before F"
		}
	}
	if reply != "" && (o.kind == "ok" || o.kind == "ref") {
		why += ", after the upstream's answer <" + reply + ">"
	}
	return Finding{Rule: rule, Verdict: Rejected, At: o.at, Text: unexplainedText + why}
}
