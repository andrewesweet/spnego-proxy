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

// Difference is a known gap between the rules and the proxies of today. Its entry
// goes when the proxies change, see lab/spec/DIFFERENCES.md.
type Difference struct {
	ID, Rule, Text string
	Flag           string // the gap is that this flag is missing
	// change takes the difference out of a recording, and returns false if the
	// difference does not touch it. It is nil if only the limits see the gap.
	change func(*Record, *recording) bool
}

// Differences are the known ones for tunnels.
var Differences = []Difference{
	{
		ID: "tls12-client-end", Rule: "TUNNEL-14",
		Text: "over TLS 1.2 the client's end of sending is passed on to the upstream proxy",
		change: func(rec *Record, r *recording) bool {
			before := len(r.outs)
			r.outs = slices.DeleteFunc(slices.Clone(r.outs), func(o output) bool {
				return rec.Scenario.Link == "tls12" && o.kind == "end" && o.dir == "up" && o.eu && !o.ed && !o.ru && o.rd == 0
			})
			return len(r.outs) < before
		},
	},
	{
		ID: "final-drain", Rule: "TUNNEL-8",
		Text: "after a refusal the client's connection is drained for less than F = 5 s",
		change: func(rec *Record, r *recording) bool {
			if len(r.outs) == 0 || r.outs[len(r.outs)-1].kind != "exit" {
				return false
			}
			for i, o := range r.outs {
				r.outs[i].clocks = clocks(rec, rec.Events, o.event, shortF)
			}
			return true
		},
	},
	{
		ID: "cut-fin", Rule: "TUNNEL-15, 16, 17",
		Text: "a tunnel that is cut ends with FIN",
		change: func(rec *Record, r *recording) bool {
			return slices.ContainsFunc(r.outs, func(o output) bool {
				return o.kind == "end" && (o.ru || o.rd != 0 || o.s || !(o.dir == "up" && o.eu || o.dir == "down" && o.ed))
			}) && r.allow("cutEnd")
		},
	},
	{
		ID: "second-connect", Rule: "TUNNEL-7, BREAKER-16",
		Text: "a 407 to a CONNECT is answered with a refusal and not with a second CONNECT",
		change: func(rec *Record, r *recording) bool {
			return slices.ContainsFunc(r.outs, func(o output) bool { return o.kind == "ref" && o.e == "407" }) && r.allow("decline")
		},
	},
	{
		ID: "signal-refuses", Rule: "TUNNEL-17",
		Text: "the signal to stop refuses a CONNECT that was admitted before it",
		change: func(rec *Record, r *recording) bool {
			return slices.ContainsFunc(r.outs, func(o output) bool { return o.kind == "ref" && o.e == "stop" }) && r.allow("stopDrop")
		},
	},
	{
		ID: "received-status", Rule: "TUNNEL-9",
		Text: "a refusal that is passed on has no `spnego-proxy; received-status=`",
	},
	{
		ID: "own-error", Rule: "TUNNEL-9",
		Text: "a refusal of a CONNECT that is not admitted has no error in Proxy-Status",
	},
	{
		ID: "tunnel-log", Rule: "TUNNEL-20",
		Text: "no line `tunnel closed` is written",
	},
	{
		ID: "setup-limit", Rule: "TUNNEL-6", Flag: "tunnel-setup-timeout",
		Text: "nothing limits the set-up of a tunnel as a whole",
	},
}

// allow turns on a planted fault of the model for this recording.
func (r *recording) allow(fault string) bool {
	r.known = append(slices.Clip(r.known), fault)
	return true
}

// excuse returns the recording with all known differences that touch it, and
// their names.
func excuse(rec *Record, r recording, known []Difference) (recording, []string) {
	r.outs = slices.Clone(r.outs)
	var ids []string
	for _, d := range known {
		if d.change != nil && d.change(rec, &r) {
			ids = append(ids, d.ID)
		}
	}
	return r, ids
}

// shortF is a little less than the shortest drain of the proxies today.
const shortF = 900 * time.Millisecond

func isKnown(known []Difference, id string) bool {
	return slices.ContainsFunc(known, func(d Difference) bool { return d.ID == id })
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
		known []string // nil is the recording as it is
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
			if f.Verdict != Accepted && isKnown(known, f.Known) {
				if !slices.Contains(j.Known, f.Known) {
					j.Known = append(j.Known, f.Known)
				}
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
		groups[key] = append(groups[key], job{i, nil, abs})
		if alt, ids := excuse(r, abs, known); len(ids) > 0 && len(alt.outs) > 0 {
			groups[key] = append(groups[key], job{i, ids, alt})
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
			switch {
			case strict[jb.i]:
				continue
			case r.got[i].accepted() && jb.known == nil:
				strict[jb.i] = true
				continue
			case r.got[i].accepted():
				excused[jb.i] = true
				for _, id := range jb.known {
					if !slices.Contains(j.Known, id) {
						j.Known = append(j.Known, id)
					}
				}
				continue
			}
			// What the known differences cannot explain either is the news.
			j.Findings = slices.DeleteFunc(j.Findings, isUnexplained)
			o := jb.rec.outs[r.got[i].Got]
			j.Unmet = o.event + 1
			j.add(unexplained(j.Record, o))
		}
		for _, jb := range groups[k] {
			j := out[jb.i]
			if jb.known != nil || strict[jb.i] {
				continue
			}
			if excused[jb.i] {
				j.Findings = slices.DeleteFunc(j.Findings, isUnexplained)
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

func isUnexplained(f Finding) bool {
	return f.Verdict == Rejected && strings.HasPrefix(f.Text, unexplainedText)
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
		if o.e == "407" {
			rule, why = "TUNNEL-7", "a refusal because of a 407, without a second CONNECT that met one too"
		} else if o.e == "stop" {
			rule, why = "TUNNEL-17", "the signal refuses a CONNECT that was admitted before it"
		} else if o.e == "?" {
			why = fmt.Sprintf("a refusal %d that names no known cause", o.n)
		}
		if reply != "" && o.e != "remote" && rule == "TUNNEL-6" {
			rule = "TUNNEL-5"
		}
	case "part", "whole":
		rule, why = "TUNNEL-9", "a refusal that looks "+map[string]string{"part": "longer than what the upstream sent", "whole": "complete and is not"}[o.kind]
	case "arr":
		rule, why = "TUNNEL-11", "payload that the proxy cannot have passed on"
		if o.dir == "up" && !open {
			rule, why = "TUNNEL-10", "client bytes before the commit, or after a refusal"
		}
	case "log":
		rule, why = "TUNNEL-20", fmt.Sprintf("a line that names %q, which did not happen first in an open tunnel that is over", o.e)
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
			if o.kind == "end" {
				why = "a tunnel that an abort cut ends with FIN"
			}
		case o.s:
			rule = "TUNNEL-17"
		}
		if open && o.kind == "end" && slices.Contains(o.clocks, "D") && !o.ru && o.rd == 0 {
			rule, why = "TUNNEL-17", "a tunnel that D cut ends with FIN"
		} else if open && o.kind == "end" && !o.ru && o.rd == 0 && slices.ContainsFunc(o.clocks, func(c string) bool { return c == "idle" || strings.HasPrefix(c, "write") }) {
			rule, why = "TUNNEL-16", "a tunnel that T cut ends with FIN"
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
