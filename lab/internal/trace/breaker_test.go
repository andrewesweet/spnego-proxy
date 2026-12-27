package trace

import (
	"fmt"
	"reflect"
	"testing"
	"time"
)

// tale builds the record of one life from short lines.
type tale struct {
	rec *Record
	now time.Duration
	x   int64
}

func life1(first string, n int) *tale {
	return &tale{rec: &Record{Scenario: &Scenario{Mode: "breaker", First: first, Threshold: n}}, now: 10 * ms}
}

func (a *tale) add(e Event) *tale {
	a.now += ms / 2
	e.T = a.now
	a.rec.Events = append(a.rec.Events, e)
	return a
}

func (a *tale) wait(d time.Duration) *tale { a.now += d; return a }

func (a *tale) arrive(i int64) *tale {
	return a.add(Event{Conn: fmt.Sprintf("c%d", i), Kind: EvArrive, Num: i})
}

func (a *tale) leave(i int64) *tale {
	return a.add(Event{Conn: fmt.Sprintf("c%d", i), Kind: EvLeave, Num: i})
}

func (a *tale) refused(i int64) *tale {
	return a.add(Event{Conn: fmt.Sprintf("c%d", i), Kind: EvHead, Num: 502, Text: "HTTP/1.1 502 Bad Gateway\r\nProxy-Status: p; error=proxy_internal_error\r\n\r\n"})
}

func (a *tale) served(i int64) *tale {
	return a.add(Event{Conn: fmt.Sprintf("c%d", i), Kind: EvHead, Num: 200, Text: "HTTP/1.1 200 OK\r\nX-Lab: 1\r\n\r\n"})
}

func (a *tale) file(what string) *tale { return a.add(Event{Conn: "p", Kind: EvFile, Text: what}) }

func (a *tale) asks(text string) *tale {
	a.x++
	return a.add(Event{Conn: "k", Kind: EvAsked, Num: a.x, Text: text})
}

// ask is a message to the KDC and its answer, which the proxy reads.
func (a *tale) ask(text, answer string) *tale {
	a.asks(text)
	return a.answer(a.x, answer)
}

func (a *tale) answer(x int64, text string) *tale {
	return a.add(Event{Conn: "k", Kind: EvSaid, Num: x, Text: text}).add(Event{Conn: "k", Kind: EvRead, Num: x})
}

// login is an AS exchange with a proof from this password. Each one differs.
func (a *tale) login(value, answer string) *tale {
	a.ask("as", "25")
	return a.ask(fmt.Sprintf("proof %s %d", value, a.x), answer)
}

func (a *tale) success(i int64) *tale {
	return a.login("right", "accept").ask("tgs", "service").served(i)
}

// lives are what TLC must explain (want is empty) or must not.
var lives = []struct {
	name, want string
	t          *tale
}{
	{"one login serves two", "", life1("right", 2).arrive(1).arrive(2).success(1).served(2)},
	{"requests of one instant in the other order", "", life1("wrong", 2).arrive(1).arrive(2).login("wrong", "24").refused(2).refused(1)},
	{"a held ticket needs no login", "", life1("right", 2).arrive(1).success(1).wait(time.Second).arrive(2).served(2)},
	{"a second login beside a held ticket", "BREAKER-6", life1("right", 2).arrive(1).success(1).wait(time.Second).arrive(2).login("right", "accept")},
	{"no login after a rejection", "", life1("wrong", 3).arrive(1).login("wrong", "24").refused(1).wait(1500 * ms).arrive(2).refused(2)},
	{"the rejected password again", "BREAKER-5", life1("wrong", 3).arrive(1).login("wrong", "24").refused(1).wait(1500*ms).arrive(2).login("wrong", "24").refused(2)},
	{"the rejected password again after a save", "BREAKER-5", life1("wrong", 3).arrive(1).login("wrong", "24").refused(1).file("wrong").wait(1500*ms).arrive(2).login("wrong", "24").refused(2)},
	{"a new password after a rejection", "", life1("wrong", 3).arrive(1).login("wrong", "24").refused(1).file("right").wait(1500 * ms).arrive(2).success(2)},
	{"a proof from the old password", "BREAKER-4", life1("right", 3).file("wrong").wait(1500*ms).arrive(1).login("right", "accept")},
	{"a login without a password", "BREAKER-1", life1("empty", 3).arrive(1).login("empty", "24").refused(1)},
	{"the breaker opens after N failures and closes after C", "", life1("right", 2).
		arrive(1).ask("as", "error").refused(1).wait(300*ms).arrive(2).ask("as", "error").refused(2).
		wait(1500 * ms).arrive(3).refused(3).wait(LimitCB).arrive(4).success(4)},
	{"one failure late", "BREAKER-9", life1("right", 1).
		arrive(1).ask("as", "error").refused(1).wait(1500*ms).arrive(2).ask("as", "error").refused(2)},
	{"one failure early", "BREAKER-9", life1("right", 2).
		arrive(1).ask("as", "error").refused(1).wait(1500 * ms).arrive(2).refused(2)},
	{"closed too late", "BREAKER-9", life1("right", 1).
		arrive(1).ask("as", "error").refused(1).wait(LimitCB + 1500*ms).arrive(2).refused(2)},
	{"a void counts as a failure", "BREAKER-8", life1("empty", 1).arrive(1).refused(1).file("right").wait(1500 * ms).arrive(2).refused(2)},
	{"two probes at once", "BREAKER-1", life1("right", 1).
		arrive(1).ask("as", "error").refused(1).wait(LimitCB+1500*ms).arrive(2).arrive(3).asks("as").asks("as").answer(2, "25").answer(3, "25")},
	{"a retired TGT", "BREAKER-7", life1("right", 3).arrive(1).login("right", "accept").ask("tgs", "32").refused(1).
		wait(1500*ms).arrive(2).ask("tgs", "32").refused(2)},
	{"a client that leaves ends no attempt", "", life1("right", 2).arrive(1).ask("as", "25").leave(1).ask("proof right a", "accept").ask("tgs", "service").
		wait(1500 * ms).arrive(2).served(2)},
}

func TestModelJudgesLives(t *testing.T) {
	tlc := model(t)
	recs := make([]*Record, len(lives))
	for i, l := range lives {
		recs[i] = l.t.wait(time.Second).add(Event{Conn: "-", Kind: EvDone}).rec
	}
	js, err := JudgeBreaker(t.Context(), tlc, recs, BreakerDifferences, wide)
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range lives {
		var got []string
		for _, f := range js[i].Findings {
			if f.Verdict != Rejected {
				continue // the record ends early
			}
			got = append(got, f.Rule)
		}
		if l.want == "" && len(got) > 0 || l.want != "" && (len(got) != 1 || got[0] != l.want) {
			t.Errorf("%s: %v %+v, want %q", l.name, js[i].Verdict, js[i].Findings, l.want)
		}
	}
}

// A refusal that counts as a failure is a known difference. It must not hide a
// proxy that opens without one.
func TestCountedRefusals(t *testing.T) {
	tlc := model(t)
	rec := life1("wrong", 2).arrive(1).login("wrong", "24").refused(1).wait(100 * ms).arrive(2).refused(2).
		file("right").wait(1300 * ms).arrive(3).refused(3).wait(time.Second).add(Event{Conn: "-", Kind: EvDone}).rec
	for _, c := range []struct {
		known   []Difference
		verdict string
	}{{BreakerDifferences, Accepted}, {BreakerDifferences[1:], Rejected}} {
		js, err := JudgeBreaker(t.Context(), tlc, []*Record{rec}, c.known, wide)
		if err != nil {
			t.Fatal(err)
		}
		if js[0].Verdict != c.verdict {
			t.Errorf("with %d known differences: %s %+v, want %s", len(c.known), js[0].Verdict, js[0].Findings, c.verdict)
		}
	}
}

func TestGenerateBreakerDependsOnlyOnTheSeed(t *testing.T) {
	for i := range 300 {
		a := GenerateBreaker(5, i, Focus{})
		if !reflect.DeepEqual(a, GenerateBreaker(5, i, Focus{})) {
			t.Fatalf("number %d differs between two calls", i)
		}
		clients := 0
		for _, s := range a.Steps {
			if s.Op == "arrive" {
				clients += max(s.N, 1)
			}
		}
		if clients > maxClients {
			t.Fatalf("number %d has %d clients, the model knows %d", i, clients, maxClients)
		}
	}
}
