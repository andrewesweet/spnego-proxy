package trace

import (
	"cmp"
	"fmt"
	"net"
	"reflect"
	"slices"
	"testing"
	"time"
)

// tale builds the record of one life from short lines.
type tale struct {
	rec *Record
	now time.Duration
	x   int64
	end time.Duration // of the tickets that are granted from now on, 0 is a day later

	tgt, service string // the names of the newest tickets
	before       string // the service ticket before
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
	if a.rec.Scenario.First != "right" {
		return a.add(Event{Conn: fmt.Sprintf("c%d", i), Kind: EvHead, Num: 500, Text: "HTTP/1.1 500 Error\r\nProxy-Status: p; error=proxy_configuration_error\r\n\r\n"})
	}
	return a.retry(i, 1)
}

func (a *tale) retry(i int64, seconds int) *tale {
	return a.add(Event{Conn: fmt.Sprintf("c%d", i), Kind: EvHead, Num: 503, Text: fmt.Sprintf("HTTP/1.1 503 Error\r\nProxy-Status: p; error=proxy_internal_error\r\nRetry-After: %d\r\n\r\n", seconds)})
}

// refused407 is the refusal of a request that has met a 407.
func (a *tale) refused407(i int64) *tale {
	return a.add(Event{Conn: fmt.Sprintf("c%d", i), Kind: EvHead, Num: 502,
		Text: "HTTP/1.1 502 Bad Gateway\r\nProxy-Status: p; error=proxy_internal_error; received-status=407\r\n\r\n"})
}

// sent is a transmission to the upstream proxy, and denied its 407.
func (a *tale) sent(i int64) *tale {
	return a.add(Event{Conn: "u", Kind: EvToken, Num: i, Text: fmt.Sprint("token ", len(a.rec.Events)), Ticket: a.service})
}

func (a *tale) denied(i int64) *tale { return a.sent(i).add(Event{Conn: "u", Kind: EvDeny, Num: i}) }

// old makes the next transmissions carry the service ticket before the newest
// one, and renewed the newest one again.
func (a *tale) old() *tale { a.service, a.before = a.before, a.service; return a }

func (a *tale) renewed() *tale { return a.old() }

func (a *tale) get(i int64) *tale {
	return a.add(Event{Conn: fmt.Sprintf("c%d", i), Kind: EvArrive, Num: i, Text: "plain"})
}

// ends lets the tickets that are granted from now on end after d.
func (a *tale) ends(d time.Duration) *tale { a.end = a.now + d; return a }

func (a *tale) tries(m int) *tale { a.rec.Tries = m; return a }

func (a *tale) served(i int64) *tale {
	return a.sent(i).add(Event{Conn: fmt.Sprintf("c%d", i), Kind: EvHead, Num: 200, Text: "HTTP/1.1 200 OK\r\nX-Lab: 1\r\n\r\n"})
}

func (a *tale) net(what string) *tale { return a.add(Event{Conn: "k", Kind: EvNet, Text: what}) }

func (a *tale) file(what string) *tale { return a.add(Event{Conn: "p", Kind: EvFile, Text: what}) }

func (a *tale) asks(text string) *tale {
	a.x++
	e := Event{Conn: "k", Kind: EvAsked, Num: a.x, Text: text}
	if text == "tgs" || text == "renew" {
		e.Ticket = a.tgt
	}
	return a.add(e)
}

// ask is a message to the KDC and its answer, which the proxy reads.
func (a *tale) ask(text, answer string) *tale {
	a.asks(text)
	return a.answer(a.x, answer)
}

func (a *tale) answer(x int64, text string) *tale {
	e := Event{Conn: "k", Kind: EvSaid, Num: x, Text: text}
	switch end := cmp.Or(a.end, a.now+24*time.Hour); text {
	case "accept", "renewed":
		e.Ticket, e.End, e.Due, e.Renew = fmt.Sprint("tgt", x), end, end-(end-a.now)/6, true
		a.tgt = e.Ticket
	case "service":
		e.Ticket, e.End = fmt.Sprint("service", x), end
		a.before, a.service = a.service, e.Ticket
	}
	return a.add(e).add(Event{Conn: "k", Kind: EvRead, Num: x})
}

// login is an AS exchange with a proof from this password. Each one differs.
func (a *tale) login(value, answer string) *tale {
	a.ask("as", "25")
	return a.ask(fmt.Sprintf("proof %s %d", value, a.x), answer)
}

func (a *tale) success(i int64) *tale {
	return a.login("right", "accept").ask("tgs", "service").served(i)
}

// lone is n lives of one request each, whose proof meets no answer.
func (a *tale) lone(n int64) *tale {
	for i := int64(1); i <= n; i++ {
		a.arrive(i).ask("as", "25").asks(fmt.Sprint("proof right ", i)).wait(20 * ms)
		a.add(Event{Conn: "k", Kind: EvLost, Num: a.x, Text: "nothing"})
		if int(i) == a.rec.Tries {
			a.retry(i, 5)
		} else {
			a.refused(i)
		}
		a.wait(1200 * ms)
	}
	return a
}

// inDoubt is a life whose KDC has refused the new TGT with error 44. The second
// request has arrived.
func inDoubt() *tale {
	return life1("right", 3).arrive(1).login("right", "accept").ask("tgs", "44").refused(1).wait(1200 * ms).arrive(2)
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
	{"a login without a password", "BREAKER-8", life1("empty", 3).arrive(1).login("empty", "24").refused(1)},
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
	{"silence after the login, and then the old TGT", "", inDoubt().asks("as").wait(time.Second).ask("tgs", "service").served(2)},
	{"silence after the proof, and then the old TGT", "", inDoubt().ask("as", "25").asks("proof right b").wait(time.Second).ask("tgs", "service").served(2)},
	{"a second proof after silence", "BREAKER-4", inDoubt().ask("as", "25").asks("proof right b").wait(time.Second).ask("proof right c", "accept").ask("tgs", "service").served(2)},
	{"an answer and then 2.5 s of nothing", "BREAKER-3", inDoubt().ask("as", "error").wait(2500*ms).ask("tgs", "service").served(2)},
	{"a rejection that was read is no silence", "BREAKER-5", inDoubt().login("right", "24").ask("tgs", "service").served(2).wait(26*time.Hour).arrive(3).login("right", "24")},
	{"silence after the renewal, and then a login", "", life1("right", 3).arrive(1).ends(12*time.Second).success(1).
		wait(11*time.Second).arrive(2).served(2).ends(12*time.Second).asks("renew").wait(500*ms).login("right", "accept").ask("tgs", "service")},
	{"silence after the renewal, and then the old TGT", "BREAKER-6", life1("right", 3).arrive(1).ends(12*time.Second).success(1).
		wait(11*time.Second).arrive(2).served(2).asks("renew").wait(500*ms).ask("tgs", "service")},
	{"a client that leaves ends no attempt", "", life1("right", 2).arrive(1).ask("as", "25").leave(1).ask("proof right a", "accept").ask("tgs", "service").
		wait(1500 * ms).arrive(2).served(2)},
	{"500 ms before a failed attempt ends, and then the next one", "", life1("right", 3).arrive(1).asks("as").wait(800*ms).arrive(2).wait(500*ms).answer(1, "error").refused(1).success(2)},
	{"500 ms before the empty file becomes valid", "", life1("empty", 3).arrive(1).wait(500 * ms).file("right").success(1)},
	{"2.5 s after its arrival without a reason", "BREAKER-3", life1("empty", 3).arrive(1).wait(2500 * ms).file("right").success(1)},
	{"500 ms before the breaker closes, and then a probe", "BREAKER-9", life1("right", 1).arrive(1).ask("as", "error").refused(1).wait(LimitCB - 500*ms).arrive(2).wait(510 * ms).success(2)},
	{"50 ms before the breaker closes, and then a probe", "", life1("right", 1).arrive(1).ask("as", "error").refused(1).wait(LimitCB - 50*ms).arrive(2).wait(60 * ms).success(2)},
	{"a second try with the old ticket after the new grant", "BREAKER-10", life1("right", 3).arrive(1).success(1).wait(1200*ms).arrive(2).denied(2).ask("tgs", "service").old().served(2)},
	{"a request beside the attempt with the old ticket", "", life1("right", 3).arrive(1).success(1).wait(1200*ms).arrive(2).denied(2).arrive(3).ask("tgs", "service").old().served(3).renewed().served(2)},

	{"no KDC can be reached, which is a failure", "", life1("right", 1).net("down").arrive(1).refused(1).net("up").wait(1200 * ms).arrive(2).refused(2).wait(LimitCB).arrive(3).success(3)},
	{"no KDC can be reached, which is no failure", "BREAKER-8", life1("right", 1).net("down").arrive(1).refused(1).net("up").wait(1200 * ms).arrive(2).success(2)},
	{"a search for the KDC for 3 s", "", life1("right", 1).net("down").arrive(1).wait(3 * time.Second).net("up").wait(500 * ms).success(1)},
	{"a failure without a packet although the KDC can be reached", "BREAKER-1", life1("right", 1).net("down").net("up").wait(10 * ms).arrive(1).refused(1)},

	{"a failed attempt refuses a burst", "", life1("right", 3).arrive(1).arrive(2).ask("as", "error").refused(1).refused(2)},
	{"a burst goes on to another attempt", "BREAKER-2", life1("right", 3).arrive(1).arrive(2).asks("as").wait(1100*ms).answer(1, "error").refused(1).wait(300*ms).ask("as", "error").refused(2)},
	{"a refresh beside the traffic", "", life1("right", 3).arrive(1).ends(12*time.Second).success(1).
		wait(11*time.Second).arrive(2).served(2).ends(12*time.Second).ask("renew", "renewed").ask("tgs", "service").wait(1500 * ms).arrive(3).served(3)},
	{"a declined renewal and no login", "BREAKER-6", life1("right", 3).arrive(1).ends(12*time.Second).success(1).
		wait(11*time.Second).arrive(2).served(2).ask("renew", "decline").wait(3 * time.Second)},
	{"a login beside the traffic after a declined renewal", "", life1("right", 3).arrive(1).ends(12*time.Second).success(1).
		wait(11*time.Second).arrive(2).served(2).ends(12*time.Second).ask("renew", "decline").login("right", "accept").ask("tgs", "service")},
	{"nothing replaces an old TGT", "BREAKER-6", life1("right", 3).arrive(1).ends(12 * time.Second).success(1).
		wait(11200 * ms).arrive(2).served(2).wait(3 * time.Second)},
	{"a refresh before its time", "BREAKER-6", life1("right", 3).arrive(1).ends(12*time.Second).success(1).
		wait(8*time.Second).arrive(2).served(2).ask("renew", "renewed")},
	{"an old TGT serves although the KDC would log in", "BREAKER-6", life1("right", 3).arrive(1).ends(12*time.Second).success(1).
		wait(11200*ms).arrive(2).served(2).ask("renew", "decline").ask("tgs", "service")},
	{"two refreshes within C", "BREAKER-6", life1("right", 3).arrive(1).ends(12*time.Second).success(1).
		wait(10900*ms).arrive(2).served(2).ask("renew", "decline").ask("as", "error").wait(300*ms).arrive(3).served(3).wait(300*ms).ask("as", "error")},
	{"a message that no request has caused", "BREAKER-6", life1("right", 3).arrive(1).ends(12*time.Second).success(1).
		wait(11200*ms).ask("renew", "renewed")},
	{"a second proof after the first has met no answer", "BREAKER-4", life1("right", 3).arrive(1).ask("as", "25").asks("proof right 1").wait(1200*ms).ask("as", "25").ask("proof right 2", "error").refused(1)},
	{"another login after an accepted proof", "BREAKER-6", life1("right", 3).arrive(1).login("right", "accept").ask("as", "25").ask("tgs", "service").served(1)},
	{"proofs without an answer, and no further one", "", life1("right", 3).tries(2).lone(2).wait(1200*ms).arrive(3).retry(3, 3)},
	{"proofs without an answer do not count", "BREAKER-15", life1("right", 3).tries(2).lone(2).wait(1200*ms).arrive(3).login("right", "accept")},
	{"four proofs and a pause", "", life1("right", 3).tries(2).arrive(1).login("right", "error").refused(1).wait(50*ms).arrive(2).login("right", "error").retry(2, 5).
		wait(1500*ms).arrive(3).retry(3, 4).wait(LimitZ - 200*ms).arrive(4).success(4)},
	{"a proof too many", "BREAKER-15", life1("right", 3).tries(2).arrive(1).login("right", "error").refused(1).wait(50*ms).arrive(2).login("right", "error").retry(2, 5).
		wait(1500*ms).arrive(3).login("right", "accept")},
	{"no proof after the pause", "BREAKER-15", life1("right", 3).tries(2).arrive(1).login("right", "error").refused(1).wait(50*ms).arrive(2).login("right", "error").retry(2, 5).
		wait(LimitZ + 1500*ms).arrive(3).refused(3)},
	{"an accepted proof does not count", "", life1("right", 3).tries(2).arrive(1).login("right", "accept").ask("tgs", "32").refused(1).
		arrive(2).login("right", "accept").ask("tgs", "32").refused(2).wait(1200 * ms).arrive(3).success(3)},
	{"accepted proofs count", "BREAKER-15", life1("right", 2).tries(2).arrive(1).login("right", "accept").ask("tgs", "32").refused(1).
		arrive(2).login("right", "accept").ask("tgs", "32").refused(2).wait(LimitCB + 1500*ms).arrive(3).refused(3)},
	{"a request waits for the refresh that it causes", "BREAKER-6", life1("right", 3).arrive(1).ends(12*time.Second).success(1).
		wait(11200*ms-time.Second).arrive(2).ask("renew", "decline").ask("as", "error").wait(1500 * ms).served(2)},
	{"a second CONNECT after a 407", "", life1("right", 3).arrive(1).login("right", "accept").ask("tgs", "service").denied(1).served(1)},
	{"two 407", "", life1("right", 3).arrive(1).login("right", "accept").ask("tgs", "service").denied(1).denied(1).refused407(1)},
	{"no second CONNECT", "BREAKER-16", life1("right", 3).arrive(1).login("right", "accept").ask("tgs", "service").denied(1).refused407(1)},
	{"a 407 to a held ticket fetches a new one", "", life1("right", 3).arrive(1).success(1).wait(1200*ms).arrive(2).denied(2).ask("tgs", "service").served(2)},
	{"a 407 to a GET asks nobody", "BREAKER-16", life1("right", 3).arrive(1).success(1).wait(1200 * ms).get(2).denied(2).refused407(2).wait(3 * time.Second)},
	{"a 407 to a GET asks nobody, and later the KDC fails", "BREAKER-16", life1("right", 3).arrive(1).success(1).wait(1200*ms).get(2).denied(2).refused407(2).wait(3*time.Second).
		arrive(3).ask("tgs", "error").refused(3)},
	{"a 407 to a GET asks nobody, and one failure would open the breaker", "BREAKER-16", life1("right", 1).arrive(1).success(1).wait(1200 * ms).arrive(2).denied(2).denied(2).refused407(2).
		wait(50 * ms).get(3).denied(3).refused407(3).wait(3 * time.Second)},
	{"a 407 to a new ticket fetches another", "BREAKER-16", life1("right", 3).arrive(1).login("right", "accept").ask("tgs", "service").denied(1).ask("tgs", "service").served(1)},
	{"a ticket for each 407", "BREAKER-16", life1("right", 3).arrive(1).success(1).wait(1200*ms).arrive(2).denied(2).ask("tgs", "service").served(2).
		wait(50*ms).arrive(3).denied(3).ask("tgs", "service").served(3)},
	{"a 407 while the KDC is down", "", life1("right", 3).arrive(1).success(1).wait(1200*ms).arrive(2).denied(2).ask("tgs", "error").served(2)},
	{"a refusal because the KDC is down", "BREAKER-16", life1("right", 3).arrive(1).success(1).wait(1200*ms).arrive(2).denied(2).ask("tgs", "error").refused407(2)},
	{"a GET that is sent again", "BREAKER-16", life1("right", 3).get(1).login("right", "accept").ask("tgs", "service").denied(1).served(1)},
	{"more requests than N without a password", "", life1("empty", 1).arrive(1).refused(1).arrive(2).refused(2).file("right").wait(1200 * ms).arrive(3).success(3)},
}

func TestModelJudgesLives(t *testing.T) {
	tlc := model(t)
	recs := make([]*Record, len(lives))
	for i, l := range lives {
		recs[i] = l.t.wait(time.Second).add(Event{Conn: "-", Kind: EvDone}).rec
	}
	js, err := JudgeBreaker(t.Context(), tlc, recs, nil, wide)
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
		slices.Sort(got)
		got = slices.Compact(got)
		if l.want == "" && len(got) > 0 || l.want != "" && (len(got) != 1 || got[0] != l.want) {
			t.Errorf("%s: %v %+v, want %q", l.name, js[i].Verdict, js[i].Findings, l.want)
		}
	}
}

// A known difference explains one thing and is named for it. Without it the same
// life is rejected.
func TestKnownLives(t *testing.T) {
	tlc := model(t)
	all := slices.Concat(Differences, BreakerDifferences)
	list := []struct {
		id string
		t  *tale
	}{
		{"burst-attempts", life1("right", 3).arrive(1).arrive(2).asks("as").wait(1100*ms).answer(1, "error").refused(1).wait(300*ms).ask("as", "error").refused(2)},
		{"second-connect", life1("right", 3).arrive(1).success(1).wait(1200 * ms).arrive(2).denied(2).refused407(2).wait(3 * time.Second)},
		{"short-ticket", life1("right", 3).arrive(1).ends(12*time.Second).login("right", "accept").ask("as", "25").ask("tgs", "service").served(1)},
		{"early-refresh", life1("right", 3).arrive(1).ends(12 * time.Second).success(1).wait(11200 * ms).arrive(2).served(2).wait(3 * time.Second)},
		{"early-refresh", life1("right", 3).arrive(1).ends(12*time.Second).success(1).wait(11200*ms).
			arrive(2).ends(12*time.Second).login("right", "accept").wait(300*ms).ask("tgs", "service").served(2).wait(time.Second)},
	}
	recs := make([]*Record, len(list))
	for i, l := range list {
		recs[i] = l.t.wait(time.Second).add(Event{Conn: "-", Kind: EvDone}).rec
	}
	js, err := JudgeBreaker(t.Context(), tlc, recs, all, wide)
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range list {
		if len(js[i].Findings) > 0 {
			t.Errorf("%s: %+v", l.id, js[i].Findings)
		}
		if len(js[i].Known) > 1 || len(js[i].Known) == 1 && js[i].Known[0] != l.id {
			t.Errorf("%d: known differences %v, want %s", i, js[i].Known, l.id)
		}
	}
}

// Beside what a switch excuses there is a fault that it must not excuse. All
// switches are on, those included that are off by default.
func TestSwitchesOfTheBreaker(t *testing.T) {
	tlc := model(t)
	old := func(d time.Duration) *tale { // a TGT that is due from 10 s on and ends at 12 s
		return life1("right", 3).arrive(1).ends(12 * time.Second).success(1).wait(d)
	}
	list := []struct {
		name, want string
		t          *tale
	}{
		{"second-connect: a GET meets 407, and no new ticket is fetched", "BREAKER-16", life1("right", 3).arrive(1).success(1).wait(1200 * ms).get(2).denied(2).refused407(2).wait(3 * time.Second)},
		{"second-connect: a CONNECT is sent a third time", "BREAKER-16", life1("right", 3).arrive(1).success(1).wait(1200 * ms).arrive(2).denied(2).denied(2).served(2)},
		{"breaker-counts-refusals: a missing password counts", "BREAKER-8", life1("empty", 1).arrive(1).refused(1).file("right").wait(1500 * ms).arrive(2).refused(2)},
		{"breaker-counts-refusals: the breaker opens a refusal early", "BREAKER-8", life1("wrong", 3).arrive(1).login("wrong", "24").refused(1).wait(100 * ms).arrive(2).refused(2).
			file("right").wait(1300 * ms).arrive(3).refused(3)},
		{"burst-attempts: the request that made the attempt makes another", "BREAKER-2", life1("right", 3).arrive(1).asks("as").wait(500*ms).arrive(2).wait(1100*ms).
			answer(1, "error").refused(2).wait(300*ms).ask("as", "error").refused(1)},
		{"early-refresh: a refresh before its time", "BREAKER-6", old(8*time.Second).arrive(2).served(2).ask("renew", "renewed")},
		{"early-refresh: a ticket is used after its end", "BREAKER-10", old(13500 * ms).arrive(2).served(2)},
		{"short-ticket: another login with a long ticket", "BREAKER-6", life1("right", 3).arrive(1).login("right", "accept").ask("as", "25").ask("tgs", "service").served(1)},
		{"short-ticket: a second proof", "BREAKER-4", life1("right", 3).arrive(1).ends(12*time.Second).login("right", "accept").login("right", "accept").ask("tgs", "service").served(1)},
	}
	recs := make([]*Record, len(list))
	for i, l := range list {
		recs[i] = l.t.wait(time.Second).add(Event{Conn: "-", Kind: EvDone}).rec
	}
	js, err := JudgeBreaker(t.Context(), tlc, recs, slices.Concat(Differences, BreakerDifferences), wide)
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range list {
		if js[i].Verdict != Rejected || !slices.Contains(js[i].Rules(), l.want) {
			t.Errorf("%s: %s %v %+v, want %s", l.name, js[i].Verdict, js[i].Known, js[i].Findings, l.want)
		}
	}
}

// The report names the fewest differences that explain a life.
func TestFewestKnownLives(t *testing.T) {
	both := life1("right", 3).arrive(1).ends(12 * time.Second).success(1).wait(11200 * ms).arrive(2).denied(2).refused407(2).wait(3 * time.Second).add(Event{Conn: "-", Kind: EvDone}).rec
	js, err := JudgeBreaker(t.Context(), model(t), []*Record{both}, slices.Concat(Differences, BreakerDifferences), wide)
	if err != nil {
		t.Fatal(err)
	}
	if js[0].Verdict != Accepted || !slices.Equal(js[0].Known, []string{"early-refresh", "second-connect"}) {
		t.Errorf("%s with %v, %+v", js[0].Verdict, js[0].Known, js[0].Findings)
	}
}

// Who waits for longer than L may be in a further attempt. Who is forgotten is not.
func TestWaitForLongerThanL(t *testing.T) {
	burst := func() *tale {
		return life1("right", 3).arrive(1).arrive(2).asks("as").wait(20 * time.Second).refused(1)
	}
	for _, c := range []struct {
		known string
		t     *tale
	}{
		{"burst-attempts", burst().asks("as").wait(LimitL)},
		{"", burst().wait(LimitL)},
		{"", life1("right", 3).arrive(1).asks("as").wait(LimitL + 5*time.Second)},
	} {
		waits := int64(2)
		if len(c.t.rec.Events) == 2 {
			waits = 1
		}
		fs := breakerLimits(c.t.add(Event{Conn: "c", Kind: EvReset, Num: waits}).rec)
		if len(fs) != 1 || fs[0].Rule != "BREAKER-2" || fs[0].Known != c.known {
			t.Errorf("%+v, want BREAKER-2 with %q", fs, c.known)
		}
	}
}

// BREAKER-3 lets a proxy give up after a time that it chooses. Then it does not
// give up sooner than it does in another life of the same run.
func TestAnAttemptDiesWithItsClient(t *testing.T) {
	waits := func(d time.Duration, answer string) *tale {
		return life1("right", 3).arrive(1).login("right", "accept").asks("tgs").wait(d).answer(3, answer)
	}
	dies := func(before *tale) *tale {
		return before.arrive(1).arrive(2).login("right", "accept").asks("tgs").leave(1).refused(2)
	}
	good := func() *tale { return life1("right", 3) }
	list := []struct {
		name string
		want string
		t    []*tale
	}{
		{"it waits longer elsewhere", "BREAKER-3", []*tale{dies(good()), waits(1200*ms, "service")}},
		{"a bad answer shows the patience too", "BREAKER-3", []*tale{dies(good()), waits(1200*ms, "60")}},
		{"a named error ended the earlier attempt", "", []*tale{good().arrive(1).arrive(2).login("right", "accept").ask("tgs", "named").asks("tgs").refused(1), waits(1200*ms, "service")}},
		{"nothing shows that it waits longer", "", []*tale{dies(good()), waits(200*ms, "service")}},
		{"the file has changed", "", []*tale{dies(good().file("right")), waits(1200*ms, "service")}},
		{"the KDC was down", "", []*tale{dies(good().net("down").net("up")), waits(1200*ms, "service")}},
		{"the attempt is old", "", []*tale{good().arrive(1).login("right", "accept").wait(2 * time.Second).asks("tgs").refused(1), waits(1200*ms, "service")}},
		{"it waits longer for a login only", "", []*tale{dies(good()), good().arrive(1).asks("as").wait(1200*ms).answer(1, "25")}},
		{"the request that S refuses", "", []*tale{good().arrive(1).asks("as").add(Event{Conn: "c1", Kind: EvHead, Num: 504, Text: "HTTP/1.1 504 T\r\n\r\n"}), good().arrive(1).asks("as").wait(1200*ms).answer(1, "25")}},
	}
	for _, c := range list {
		var recs []*Record
		for _, l := range c.t {
			recs = append(recs, l.rec)
		}
		recs[0].Scenario.Setup = true
		var got string
		if f := tooSoon(recs[0], patience(recs)); f != nil {
			got = f.Rule
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The 504 of S is a refusal like the others for what it may not say.
func TestTheAnswerOfS(t *testing.T) {
	answer := func(status string) []string {
		rec := life1("right", 3).arrive(1).ask("as", "25").wait(LimitS).add(Event{Conn: "c1", Kind: EvHead, Num: 504,
			Text: "HTTP/1.1 504 Gateway Timeout\r\n" + status + "\r\n\r\n"}).add(Event{Conn: "-", Kind: EvDone}).rec
		rec.Scenario.Setup = true
		var rules []string
		for _, f := range breakerLimits(rec) {
			rules = append(rules, f.Rule)
		}
		return rules
	}
	good := "Proxy-Status: p; error=proxy_internal_error"
	for _, c := range []struct {
		status string
		want   []string
	}{
		{good, nil},
		{"Proxy-Status: p; error=http_response_timeout", []string{"BREAKER-13"}},
		{good + "\r\nX-Note: correct-horse-1", []string{"BREAKER-14"}},
		{good + "\r\nProxy-Authenticate: Negotiate", []string{"BREAKER-12"}},
		{good + "\r\nRetry-After: 5", []string{"BREAKER-13"}},
	} {
		if got := answer(c.status); !slices.Equal(got, c.want) {
			t.Errorf("%q: %v, want %v", c.status, got, c.want)
		}
	}
}

// A refusal that counts as a failure is a known difference. It must not hide a
// proxy that opens without one.
func TestCountedRefusals(t *testing.T) {
	tlc := model(t)
	rec := life1("wrong", 2).arrive(1).login("wrong", "24").refused(1).wait(100*ms).arrive(2).refused(2).
		file("right").wait(1300*ms).arrive(3).retry(3, 1).wait(time.Second).add(Event{Conn: "-", Kind: EvDone}).rec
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

func TestRefusalRows(t *testing.T) {
	var recs []*Record
	for _, seconds := range []int{4, 5, 6, 0, 1, 3, 7} {
		a := life1("right", 1).tries(1).arrive(1).login("right", "error").retry(1, seconds)
		recs = append(recs, a.wait(time.Second).add(Event{Conn: "-", Kind: EvDone}).rec)
	}
	a := life1("right", 1).arrive(1).ask("as", "named").retry(1, 2)
	recs = append(recs, a.wait(time.Second).add(Event{Conn: "-", Kind: EvDone}).rec)
	js, err := JudgeBreaker(t.Context(), model(t), recs, nil, wide)
	if err != nil {
		t.Fatal(err)
	}
	for i, j := range js {
		if i < 3 && j.Verdict != Accepted || i >= 3 && !slices.Contains(j.Rules(), "BREAKER-13") {
			t.Errorf("%d: %s %v", i, j.Verdict, j.Findings)
		}
	}
}

func TestRelayWhenUDPBusy(t *testing.T) {
	busy, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	l := &life{done: make(chan struct{})}
	first := true
	release, err := l.startRelay(func() (int, func(), error) {
		if first {
			first = false
			return busy.LocalAddr().(*net.UDPAddr).Port, func() {}, nil
		}
		return holdPort()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	defer l.hush()
	defer close(l.done)
	if l.kdcEnd == busy.LocalAddr().String() {
		t.Fatal("reused the busy port")
	}
}

func TestNamedCopy(t *testing.T) {
	// A copy can get the same answer. The model may skip that packet,
	// but it must retain the cause when the proxy reads the other one.
	a := life1("right", 3).tries(2).arrive(1).ask("as", "25").
		asks("proof right p").asks("proof right p").
		add(Event{Conn: "k", Kind: EvSaid, Num: 2, Text: "named"}).answer(3, "named").
		add(Event{Conn: "c1", Kind: EvHead, Num: 500, Text: "HTTP/1.1 500 Error\r\nProxy-Status: p; error=proxy_configuration_error\r\n\r\n"}).
		wait(1200*ms).arrive(2).retry(2, 4).wait(time.Second).add(Event{Conn: "-", Kind: EvDone})
	js, err := JudgeBreaker(t.Context(), model(t), []*Record{a.rec}, nil, wide)
	if err != nil {
		t.Fatal(err)
	}
	if js[0].Verdict != Accepted {
		t.Fatal(js[0].Findings)
	}
}

func TestLateRow(t *testing.T) {
	a := life1("right", 1).arrive(1).login("right", "error").retry(1, 2).
		wait(100*ms).arrive(2).retry(2, 99).wait(time.Second).add(Event{Conn: "-", Kind: EvDone})
	js, err := JudgeBreaker(t.Context(), model(t), []*Record{a.rec}, nil, wide)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(js[0].Rules(), "BREAKER-13") {
		t.Fatal("a 99 s wait passed with C = 2 s", js[0].Findings)
	}
}
