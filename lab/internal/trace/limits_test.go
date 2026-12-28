package trace

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const limitF = 5 * time.Second

func reply(t time.Duration, conn, class string) Event {
	return Event{T: t, Conn: conn, Kind: EvReply, Text: class}
}

func ask(t time.Duration, conn string, n int64, token string) Event {
	text := "CONNECT x"
	if token != "" {
		text += " token " + token
	}
	return Event{T: t, Conn: conn, Kind: EvAsk, Num: n, Text: text}
}

// says is the final header section that the client gets.
func says(t time.Duration, status int, fields ...string) Event {
	text := fmt.Sprintf("HTTP/1.1 %d X\r\n", status)
	for _, f := range fields {
		text += f + "\r\n"
	}
	return Event{T: t, Conn: "c", Kind: EvHead, Num: int64(status), Text: text + "\r\n"}
}

func probed(t time.Duration, dir string, received, passed int64) Event {
	return Event{T: t, Conn: "p", Kind: EvProbe, Dir: dir, Off: received, Num: passed}
}

func took(t time.Duration, dir string, off int64, how string) Event {
	return Event{T: t, Conn: "p", Kind: EvTook, Dir: dir, Off: off, Text: how}
}

// The limits allow what the rules leave open, and see what they forbid.
func TestLimitsOfTheRules(t *testing.T) {
	const own = "Proxy-Status: spnego-proxy; received-status=403"
	mib := func(n int64) int64 { return n << 20 }
	reset := func(t time.Duration) []Event {
		return []Event{at(t, "f1", EvReset, "up", 0), at(t, "f1", EvGone, "", 0), at(t, "c", EvReset, "down", 0), at(t, "c", EvGone, "", 0)}
	}
	refused := func(evs ...Event) *Record {
		r := upstream(append([]Event{reply(2*ms, "f1", "403"), at(2*ms, "f1", EvBody, "", 10), at(2*ms, "f1", EvBodyEnd, "", 0), says(3*ms, 403, own)}, evs...)...)
		return r
	}
	held := func(evs ...Event) *Record { // the proxy has read bytes up to 9 from the target, which then aborts
		return direct(append([]Event{at(2*ms, "f1", EvSend, "down", 9), at(3*ms, "c", EvArr, "down", 4), probed(4*ms, "down", 9, 9), at(5*ms, "f1", EvRst, "down", 0)}, evs...)...)
	}
	// The far side does not read until resume, and the proxy has 9 bytes for it
	// from read on. Bytes the other way keep the tunnel from being silent. There
	// are no probes over TLS.
	stalled := func(read, resume time.Duration) *Record {
		evs := []Event{at(2*ms, "f1", EvPause, "down", 0), at(3*ms, "c", EvSend, "up", 9)}
		for i := int64(1); time.Duration(i)*500*ms < resume+400*ms; i++ {
			t := time.Duration(i) * 500 * ms
			evs = append(evs, at(t, "f1", EvSend, "down", i), at(t+ms, "c", EvArr, "down", i))
		}
		evs = append(evs, took(read, "up", 9, "read"), at(resume, "f1", EvResume, "down", 0), at(resume+2*ms, "f1", EvArr, "up", 4))
		slices.SortStableFunc(evs, func(a, b Event) int { return cmp.Compare(a.T, b.T) })
		return direct(evs...)
	}
	// The far side reads nothing, and the proxy resets both connections at end.
	unread := func(end time.Duration) *Record {
		return direct(at(2*ms, "f1", EvPause, "down", 0), at(3*ms, "c", EvSend, "up", 9), took(4*ms, "up", 9, "read"),
			at(end, "c", EvReset, "down", 0), at(end+ms, "c", EvGone, "", 0), at(end+2*ms, "c", EvRst, "up", 0),
			Event{T: end + 3*ms, Conn: "f1", Kind: EvTCP, Off: 4, Num: 9}, at(end+3*ms, "f1", EvReset, "up", 4), at(end+3*ms, "f1", EvGone, "", 0))
	}
	// The client sends 5 bytes with its CONNECT, and the upstream agrees later than T.
	const late = 2 * LimitT
	early := func(evs ...Event) *Record {
		r := upstreamAt(late-4*ms, append([]Event{reply(late-3*ms, "f1", "200"), at(late-ms, "f1", EvArr, "up", 5)}, evs...)...)
		r.Events = slices.Insert(r.Events, 1, at(ms, "c", EvSend, "up", 5))
		slices.SortStableFunc(r.Events, func(a, b Event) int { return cmp.Compare(a.T, b.T) })
		return r
	}
	for _, c := range []struct {
		name    string
		rec     *Record
		now     time.Duration
		verdict string
		rule    string
	}{
		{"a second CONNECT without a token", upstream(reply(2*ms, "f1", "407"), at(2*ms, "f1", EvRest, "", 0), ask(3*ms, "f1", 2, "")), 4 * ms, Rejected, "TUNNEL-7"},

		{"F after the client's abort", direct(append([]Event{at(2*ms, "c", EvRst, "up", 0)}, at(limitF+3*ms, "f1", EvReset, "up", 0), at(limitF+3*ms, "f1", EvGone, "", 0))...), limitF + 5*ms, Accepted, ""},
		{"more than F after the client's abort", direct(at(2*ms, "c", EvRst, "up", 0)), limitF + Hard + 10*ms, Rejected, "TUNNEL-15"},
		{"F after the target's abort", direct(at(2*ms, "f1", EvRst, "down", 0), at(limitF+3*ms, "c", EvReset, "down", 0), at(limitF+3*ms, "c", EvGone, "", 0)), limitF + 5*ms, Accepted, ""},
		{"the client's abort before the commit", upstream(at(2*ms, "c", EvRst, "up", 0)), Hard + 10*ms, Rejected, "TUNNEL-15"},
		{"T and F", direct(reset(LimitT + limitF + 5*ms)...), LimitT + limitF + 6*ms, Waiting, "TUNNEL-20"},
		{"more than T and F", direct(), LimitT + limitF + Hard + 10*ms, Rejected, "TUNNEL-16"},
		{"a byte after T", direct(at(LimitT+Hard+10*ms, "c", EvSend, "up", 5), at(LimitT+Hard+11*ms, "f1", EvArr, "up", 5)), LimitT + Hard + 20*ms, Rejected, "TUNNEL-16"},
		{"a byte that comes right behind a late agreement", upstreamAt(2*LimitT, at(2*LimitT-ms/10, "f1", EvSend, "down", 5), reply(2*LimitT-ms/5, "f1", "200"),
			says(2*LimitT, 200), at(2*LimitT+ms, "c", EvArr, "down", 5)), 2*LimitT + 2*ms, Waiting, ""},
		{"the same, after a byte that came with the CONNECT", early(at(late-2*ms, "f1", EvSend, "down", 5), says(late, 200), at(late+ms, "c", EvArr, "down", 5)), late + 2*ms, Waiting, ""},
		{"a byte after T, after one that came with the CONNECT", early(says(late, 200), at(late+LimitT+Hard+10*ms, "f1", EvSend, "down", 5), at(late+LimitT+Hard+11*ms, "c", EvArr, "down", 5)),
			late + LimitT + Hard + 20*ms, Rejected, "TUNNEL-16"},
		{"a byte that is sent when T may have passed", direct(at(LimitT-500*ms, "c", EvSend, "up", 5), took(LimitT-400*ms, "up", 5, "read")), LimitT + Hard + 20*ms, Waiting, "TUNNEL-16"},
		{"a byte that is lost although a later one proves that T has not passed", direct(at(LimitT-500*ms, "c", EvSend, "up", 5), took(LimitT-400*ms, "up", 5, "read"),
			at(LimitT-300*ms, "f1", EvSend, "down", 5), at(LimitT-299*ms, "c", EvArr, "down", 5)), LimitT + Hard + 20*ms, Rejected, "TUNNEL-12"},
		{"over TLS, held bytes of a write that T may have ended", stalled(LimitT+500*ms, LimitT+time.Second), LimitT + time.Second + Hard + 20*ms, Waiting, "TUNNEL-16"},
		{"over TLS, held bytes that are lost before T", stalled(100*ms, time.Second), time.Second + Hard + 400*ms, Rejected, "TUNNEL-12"},
		{"over TLS, held bytes that are lost although later ones prove that T has not passed", stalled(100*ms, LimitT+Hard), LimitT + 2*Hard + 400*ms, Rejected, "TUNNEL-12"},
		{"counters that the kernel gives after the reset", direct(at(2*ms, "f1", EvSend, "down", 9), at(2*ms, "c", EvPause, "up", 0), probed(3*ms, "down", 9, 4),
			at(LimitT+5*ms, "f1", EvReset, "up", 0), at(LimitT+6*ms, "f1", EvGone, "", 0), probed(LimitT+Hard+50*ms, "down", 0, 4)), LimitT + Hard + 60*ms, Waiting, "TUNNEL-16"},
		{"bytes that the proxy's TCP still has F after T, when the client answers the proxy's reset with its own", unread(LimitT + limitF + 5*ms), LimitT + limitF + 20*ms, Waiting, "TUNNEL-20"},
		{"the same before F has passed", unread(LimitT + limitF - 2*Hard), LimitT + limitF, Rejected, "TUNNEL-15"},
		{"held bytes when the client leaves after T", direct(at(LimitT-500*ms, "c", EvSend, "up", 5), probed(LimitT-400*ms, "up", 5, 0), at(LimitT-300*ms, "c", EvRst, "up", 0),
			at(LimitT+limitF, "f1", EvReset, "up", 0), at(LimitT+limitF, "f1", EvGone, "", 0)), LimitT + limitF + 20*ms, Accepted, ""},

		{"a refusal without its last bytes", refused(at(4*ms, "c", EvRefBody, "", 5), at(4*ms, "c", EvWhole, "", 5), at(5*ms, "c", EvEnd, "down", 0)), 6 * ms, Rejected, "TUNNEL-9"},
		{"a whole refusal", refused(at(4*ms, "c", EvRefBody, "", 10), at(4*ms, "c", EvWhole, "", 10), at(5*ms, "c", EvEnd, "down", 0)), 6 * ms, Waiting, "TUNNEL-8"},

		{"held bytes that the receiver's TCP may have thrown away", held(at(6*ms, "c", EvReset, "down", 0)), 7 * ms, Undecided, "TUNNEL-15"},
		{"held bytes that never came to the receiver's TCP", held(Event{T: 6 * ms, Conn: "c", Kind: EvTCP, Off: 4, Num: 9}, at(6*ms, "c", EvReset, "down", 0)), 7 * ms, Rejected, "TUNNEL-15"},
		{"held bytes before a clean FIN", held(at(6*ms, "c", EvEnd, "down", 0)), 7 * ms, Rejected, "TUNNEL-15"},

		{"no line, and the process runs on", direct(append(reset(LimitT+5*ms), at(LimitT+2*time.Second, "-", EvDone, "", 0))...), LimitT + 2*time.Second, Undecided, "TUNNEL-20"},
		{"no line, and the process has ended", direct(append(reset(LimitT+5*ms), at(LimitT+2*time.Second, "-", EvDone, "", 0), at(LimitT+3*time.Second, "p", EvOver, "", 0))...), LimitT + 2*time.Second, Rejected, "TUNNEL-20"},

		{"15 MiB for a reader that stands still", direct(probed(5*ms, "down", mib(15), 0)), 6 * ms, Waiting, ""},
		{"a little more than 16 MiB", direct(probed(5*ms, "down", mib(18), 0)), 6 * ms, Undecided, "TUNNEL-13"},
		{"far more than 16 MiB", direct(probed(4*ms, "down", mib(18), 0), probed(5*ms, "down", mib(32), 0)), 6 * ms, Rejected, "TUNNEL-13"},
		{"a late byte that nobody saw at the proxy", direct(at(2*ms, "c", EvSend, "up", 5), at(1500*ms, "f1", EvArr, "up", 5)), 1510 * ms, Undecided, "TUNNEL-12"},
		{"a late byte that the proxy had read", direct(at(2*ms, "c", EvSend, "up", 5), took(200*ms, "up", 5, "read"), at(1500*ms, "f1", EvArr, "up", 5)), 1510 * ms, Rejected, "TUNNEL-12"},
		{"a byte that lies in the proxy's TCP for ever", direct(at(2*ms, "c", EvSend, "up", 5), took(200*ms, "up", 5, "arrived")), 1500 * ms, Rejected, "TUNNEL-12"},
	} {
		got, rule := verdict(c.rec, c.now)
		if got != c.verdict || rule != c.rule && c.rule != "" {
			t.Errorf("%s: %s %s, want %s %s: %+v", c.name, got, rule, c.verdict, c.rule, Limits(c.rec, c.now, limitF))
		}
	}
}

// The upstream answers the first CONNECT with a 407 and resets that connection. The
// second one goes over f2. The end of f1 says nothing about it, and that of f2 does.
func TestOnlyTheAnsweringConnectionCounts(t *testing.T) {
	const own = "Proxy-Status: spnego-proxy; received-status=403"
	second := func(evs ...Event) *Record {
		return upstream(append([]Event{reply(2*ms, "f1", "407"), at(2*ms, "f1", EvRest, "", 0), at(3*ms, "f1", EvRst, "down", 0),
			at(4*ms, "f2", EvConn, "", 0), ask(4*ms, "f2", 2, "b")}, evs...)...)
	}
	refused := func(evs ...Event) *Record {
		return second(append([]Event{reply(5*ms, "f2", "403te"), says(6*ms, 403, own)}, evs...)...)
	}
	body := []Event{at(7*ms, "f2", EvBody, "", 10), at(8*ms, "f2", EvBodyEnd, "", 0)}
	seen := func(n int64) []Event {
		return append(slices.Clone(body), at(9*ms, "c", EvRefBody, "", n), at(9*ms, "c", EvWhole, "", n), at(10*ms, "c", EvEnd, "down", 0))
	}
	tunnel := func(evs ...Event) *Record {
		return second(append([]Event{reply(5*ms, "f2", "200"), says(6*ms, 200)}, evs...)...)
	}
	aborted := func(rst Event, evs ...Event) *Record {
		rst.Text = "read"
		return second(append([]Event{reply(5*ms, "f2", "200"), rst}, evs...)...)
	}
	lost := says(8*ms, 502, "Proxy-Status: spnego-proxy; error=connection_terminated")
	late := Hard + 20*ms
	for _, c := range []struct {
		name    string
		rec     *Record
		now     time.Duration
		verdict string
		rule    string
	}{
		{"the refusal stalls", refused(), late, Waiting, "TUNNEL-9"},
		{"the refusal stalls for more than R", refused(), LimitR + late, Rejected, "TUNNEL-9"},
		{"the refusal is cut by a reset", refused(at(7*ms, "f2", EvRst, "down", 0)), late, Rejected, "TUNNEL-9"},
		{"the refusal is cut by FIN", refused(at(7*ms, "f2", EvFin, "down", 0)), late, Rejected, "TUNNEL-9"},
		{"the client sees the cut", refused(at(7*ms, "f2", EvRst, "down", 0), at(8*ms, "c", EvReset, "down", 0), at(8*ms, "c", EvGone, "", 0)), late, Accepted, ""},
		{"the refusal comes whole", refused(seen(10)...), 11 * ms, Waiting, "TUNNEL-8"},
		{"the refusal loses its last bytes", refused(seen(5)...), 11 * ms, Rejected, "TUNNEL-9"},
		{"the refusal never comes", refused(body...), late, Rejected, "TUNNEL-9"},
		{"the tunnel loses a byte", tunnel(at(7*ms, "c", EvSend, "up", 5), took(8*ms, "up", 5, "read")), late, Rejected, "TUNNEL-12"},
		{"the tunnel is cut before it loses a byte", tunnel(at(7*ms, "c", EvSend, "up", 5), took(8*ms, "up", 5, "read"), at(9*ms, "f2", EvRst, "down", 0),
			at(10*ms, "c", EvReset, "down", 0), at(10*ms, "c", EvGone, "", 0), at(10*ms, "f2", EvGone, "", 0), Event{T: 10 * ms, Conn: "p", Kind: EvLog, Off: 5, Text: "remote_aborted"}), late, Accepted, ""},
		{"the proxy had read the 200", aborted(at(6*ms, "f2", EvRst, "down", 0), lost), 9 * ms, Rejected, "TUNNEL-4"},
	} {
		got, rule := verdict(c.rec, c.now)
		if got != c.verdict || rule != c.rule && c.rule != "" {
			t.Errorf("%s: %s %s, want %s %s: %+v", c.name, got, rule, c.verdict, c.rule, Limits(c.rec, c.now, limitF))
		}
	}
}

// F starts with an abort of the tunnel, and not with that of the connection of a 407.
func TestAbortBeforeTheTunnelStartsNoClock(t *testing.T) {
	for _, c := range []struct {
		conn string
		want bool
	}{{"f1", false}, {"f2", true}, {"c", true}} {
		evs := []Event{reply(2*ms, "f1", "407"), at(3*ms, "f1", EvRst, "down", 0), at(4*ms, "f2", EvConn, "", 0), ask(4*ms, "f2", 2, "b"),
			reply(5*ms, "f2", "200"), says(6*ms, 200)}
		if c.conn != "f1" {
			evs = append(evs, at(7*ms, c.conn, EvRst, "down", 0))
		}
		r := upstream(append(evs, at(limitF+10*ms, "f2", EvReset, "up", 0))...)
		if got := slices.Contains(clocks(r, r.Events, len(r.Events)-1, limitF), "Fdrain"); got != c.want {
			t.Errorf("after an abort of %s F may have passed: %v", c.conn, got)
		}
	}
}

// A target is compared as an authority: the host without case, the port as a number.
func TestTheProxyMayWriteTheTargetInItsOwnWay(t *testing.T) {
	for _, c := range []struct {
		line string
		ok   bool
	}{
		{"CONNECT x1.test:443 HTTP/1.1", true},
		{"CONNECT X1.TEST:443 HTTP/1.1", true},
		{"CONNECT x1.Test:00443 HTTP/1.1", true},
		{"CONNECT x1.other:444 HTTP/1.1", false},
		{"CONNECT x1.test:444 HTTP/1.1", false},
		{"CONNECT x1.other:443 HTTP/1.1", false},
		{"CONNECT x1.test HTTP/1.1", false},
		{"GET http://x1.test:443/ HTTP/1.1", false},
	} {
		r := &rig{live: map[uint32]*exchange{}, over: map[uint32]time.Time{}}
		x := &exchange{rig: r, id: 1, target: "x1.test:443", sc: &Scenario{}}
		x.rec = newRecord(x.sc, 1)
		r.live[1] = x
		raw := c.line + "\r\nHost: x1.test:443\r\nProxy-Authorization: Negotiate YQ==\r\n\r\n"
		if r.owner(raw) != x {
			t.Errorf("%s: the exchange is not found", c.line)
			continue
		}
		f := &farSide{x: x, link: &link{}, name: "f1"}
		x.far = []*farSide{f}
		f.ask(raw)
		if ok := !x.rec.has(EvBad, ""); ok != c.ok {
			t.Errorf("%s: accepted is %v, want %v", c.line, ok, c.ok)
		}
	}
}

// What a switch excuses in the limits is one thing, and not its neighbour.
func TestSwitchesInTheLimits(t *testing.T) {
	refusal := func(class string, fields ...string) *Record {
		return upstream(reply(2*ms, "f1", class), at(2*ms, "f1", EvBodyEnd, "", 0), says(3*ms, 403, fields...),
			at(3*ms, "c", EvWhole, "", 0), at(3*ms, "c", EvEnd, "down", 0))
	}
	edge, corp := "Proxy-Status: "+innerStatus[0], "Proxy-Status: "+innerStatus[1]
	own := "Proxy-Status: spnego-proxy; received-status=403"
	lostAtT := direct(at(2*ms, "f1", EvSend, "down", 9000), at(3*ms, "c", EvArr, "down", 4000),
		Event{T: LimitT + 5*ms, Conn: "c", Kind: EvTCP, Off: 4000, Num: 9000}, at(LimitT+5*ms, "c", EvReset, "down", 0), at(LimitT+5*ms, "c", EvGone, "", 0))
	drained := func(d time.Duration) *Record {
		r := refusal("403", own)
		r.Events = append(r.Events, at(3*ms+d, "c", EvGone, "", 0))
		return r
	}
	for _, c := range []struct {
		name, known string
		rec         *Record
	}{
		{"no own member", "received-status", refusal("403")},
		{"no own member after those of the upstream", "received-status", refusal("403ps", edge, corp)},
		{"the upstream's members are gone", "", refusal("403ps", own)},
		{"the upstream's members are gone, and the own one too", "", refusal("403ps")},
		{"a Proxy-Status for this hop is passed on", "", refusal("403hop", edge, corp, own)},
		{"and there is no own member either", "", refusal("403hop", edge, corp)},
		{"an own member with another status", "", refusal("403", "Proxy-Status: spnego-proxy; received-status=502")},
		{"bytes are lost when T cuts the tunnel", "", lostAtT},
		{"a final drain of 1 s", "final-drain", drained(time.Second)},
		{"no final drain", "", drained(ms)},
	} {
		var known []string
		for _, f := range Limits(c.rec, LimitT+10*ms, limitF) {
			if f.Verdict == Rejected {
				known = append(known, f.Known)
			}
		}
		slices.Sort(known)
		if known = slices.Compact(known); len(known) == 0 || known[0] != c.known || c.known != "" && len(known) > 1 || slices.Contains(known, "cut-fin") {
			t.Errorf("%s: %q, want %q", c.name, known, c.known)
		}
	}
	for _, d := range slices.Concat(Differences, BreakerDifferences) {
		if d.Flag == "" {
			continue
		}
		list := slices.Concat(Differences, BreakerDifferences)
		if faults, notes := missingFlags(map[string]bool{}, list, []Difference{d}); len(faults) > 0 || len(notes) != 1 {
			t.Errorf("%s: a missing flag is %v %v", d.ID, faults, notes)
		}
		if faults, notes := missingFlags(map[string]bool{d.Flag: true}, list, []Difference{d}); len(faults)+len(notes) > 0 {
			t.Errorf("%s: a flag that is there is %v %v", d.ID, faults, strings.Join(notes, ", "))
		}
	}
}

func TestWaitForPlaceStartsAtAccept(t *testing.T) {
	// Accept can precede both the return of Dial and the client's first write.
	for _, tc := range []struct {
		elapsed time.Duration
		wrong   bool
	}{{2999 * ms, true}, {3000 * ms, false}, {3020 * ms, false}, {4020 * ms, false}, {4100 * ms, true}} {
		r := &Record{Scenario: &Scenario{Full: true, Crowd: 1, Request: "good"}, Events: []Event{
			{Kind: EvFull, Conn: "c", T0: ms, T: 21 * ms},
			says(ms+tc.elapsed, 503, "Connection: example, Close", "Proxy-Status: spnego-proxy; error=proxy_internal_response", "Content-Length: 0"),
			{Kind: EvWhole, Conn: "c", T: ms + tc.elapsed}, {Kind: EvEnd, Conn: "c", Dir: "down", T: ms + tc.elapsed},
		}}
		fs := Limits(r, 5*time.Second, limitF)
		if slices.ContainsFunc(fs, func(f Finding) bool { return f.Verdict == Rejected }) != tc.wrong {
			t.Errorf("%v: %v", tc.elapsed, fs)
		}
	}
}

func TestLookupMayTakeUntilC(t *testing.T) {
	r := &Record{Scenario: &Scenario{Mode: "direct", Far: "nxdomain", Request: "good"}, Events: []Event{{Kind: EvConnect, Conn: "c", T: ms}}}
	if fs := Limits(r, LimitC, limitF); !slices.ContainsFunc(fs, func(f Finding) bool { return f.Rule == "TUNNEL-6" && f.Verdict == Waiting }) {
		t.Errorf("ended before C: %v", fs)
	}
}

// Seed 9602, scenario 283, reduced to the sends around the disputed
// byte, the kernel counters and the slow reader. The client resets
// before reading byte 1507328. Nothing shows who had byte 2097152.
func TestDeliveryToSlowClient(t *testing.T) {
	const us = time.Microsecond
	for _, tc := range []struct {
		name           string
		passed, next   int64
		want, byteText string
	}{
		{"passed to TCP", 1617416, 1888192, Undecided, "byte 2097152 down"},
		{"held at the proxy", 1507327, 1507327, Rejected, "byte 1507328 down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := direct(
				at(58618*us, "c", EvPause, "up", 0),
				at(73781*us, "f1", EvSend, "down", 983040),
				at(87276*us, "c", EvResume, "up", 0),
				at(87309*us, "f1", EvSend, "down", 1507328),
				at(95117*us, "f1", EvSend, "down", 2097152),
				at(562118*us, "c", EvArr, "down", 1090344),
				probed(567981*us, "down", 1702112, tc.passed),
				at(589855*us, "c", EvArr, "down", 1191704),
				probed(610334*us, "down", 1964256, tc.next),
				at(1812944*us, "c", EvArr, "down", 1332160),
				at(1814387*us, "c", EvRst, "up", 0),
				at(1816132*us, "c", EvArr, "down", 1375600))
			got := newTimeline(r, 1856756*us).delivery("down")
			if len(got) != 1 || got[0].Verdict != tc.want || !strings.Contains(got[0].Text, tc.byteText) {
				t.Fatalf("want %s for %s, got %+v", tc.want, tc.byteText, got)
			}
		})
	}
}

func TestDeliveryEvidence(t *testing.T) {
	sent := at(2*ms, "c", EvSend, "up", 5)
	read := took(3*ms, "up", 5, "read")
	passed := probed(4*ms, "up", 5, 5)
	late := at(1500*ms, "f1", EvArr, "up", 5)
	fin := at(5*ms, "c", EvFin, "up", 0)
	for _, tc := range []struct {
		name   string
		events []Event
		want   string
	}{
		{"late read", []Event{passed, late}, Accepted},
		{"opposite direction", []Event{probed(4*ms, "down", 5, 5), late}, Rejected},
		{"one byte short", []Event{probed(4*ms, "up", 5, 4), late}, Rejected},
		{"late pass", []Event{probed(1400*ms, "up", 5, 5), late}, Rejected},
		{"probe after release", []Event{at(1100*ms, "c", EvRst, "up", 0), probed(1400*ms, "up", 5, 5)}, Undecided},
		{"log alone", []Event{{T: 4 * ms, Kind: EvLog, Conn: "p", Off: 5}, late}, Rejected},
		{"receiver saw it first", []Event{at(4*ms, "f1", EvArr, "up", 5), probed(1400*ms, "up", 5, 5)}, Accepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := direct(append([]Event{sent, read}, tc.events...)...)
			got := newTimeline(r, 1600*ms).delivery("up")
			if len(got) != 1 || got[0].Verdict != tc.want {
				t.Fatalf("want %s, got %+v", tc.want, got)
			}
		})
	}
	// A later sample of the input queue cannot restart the clock.
	held := direct(sent, probed(4*ms, "up", 5, 4), took(1300*ms, "up", 5, "read"), late)
	if got := newTimeline(held, 1600*ms).delivery("up"); got[0].Verdict != Rejected {
		t.Errorf("later sample hid the hold: %+v", got)
	}
	// TUNNEL-14 waits until the reader sees the last byte. A byte
	// counter neither starts that clock nor proves the FIN was sent.
	r := direct(sent, read, passed, fin, late)
	got := newTimeline(r, 1600*ms).delivery("up")
	if len(got) != 2 || got[1].Rule != "TUNNEL-14" || got[1].At != late.T || got[1].Verdict != Waiting {
		t.Errorf("premature FIN deadline: %+v", got)
	}
	got = newTimeline(r, 3000*ms).delivery("up")
	if len(got) != 2 || got[1].Verdict != Rejected {
		t.Errorf("missing FIN excused: %+v", got)
	}
}

func TestPassedBytesStillNeedChecking(t *testing.T) {
	sent := at(2*ms, "f1", EvSend, "down", 5)
	passed := probed(3*ms, "down", 5, 5)
	r := direct(sent, passed)
	if got := newTimeline(r, 4*ms).delivery("down"); len(got) != 1 || got[0].Verdict != Waiting {
		t.Fatalf("stopped watching before the client read the payload: %+v", got)
	}
	for _, tc := range []struct {
		name, payload string
	}{
		{"corrupt", "abXde"},
		{"lost and repeated", "abdee"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := direct(sent, passed)
			rec.start = time.Now().Add(-1500 * ms)
			x := exchange{rec: rec, final: &head{}, down: stream{text: "abcde"}}
			x.fromProxy([]byte(tc.payload))
			if got, rule := verdict(rec, rec.now()); got != Rejected || rule != "TUNNEL-11" {
				t.Fatalf("accepted a bad stream with the right count: %s %s", got, rule)
			}
		})
	}
}
