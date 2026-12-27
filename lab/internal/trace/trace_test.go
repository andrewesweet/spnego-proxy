package trace

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const ms = time.Millisecond

func TestStreamNamesEveryByte(t *testing.T) {
	s := stream{ex: 7, id: streamUp, text: "GET / HTTP/1.1\r\n"}
	whole := make([]byte, 1000)
	s.fill(0, whole)
	if !strings.HasPrefix(string(whole), s.text) {
		t.Fatalf("the stream does not start with its text: %q", whole[:20])
	}
	for _, cut := range []int{1, 15, 16, 17, 23, 500} {
		if i := s.check(int64(cut), whole[cut:]); i != -1 {
			t.Errorf("a part from %d on is not recognised at %d", cut, i)
		}
	}
	if s.check(101, whole[100:200]) == -1 {
		t.Error("bytes that moved by one are accepted")
	}
	for _, other := range []stream{{ex: 8, id: streamUp}, {ex: 7, id: streamDown}} {
		if other.check(100, whole[100:200]) == -1 {
			t.Errorf("bytes of another stream are accepted: %+v", other)
		}
	}
}

func TestGenerateDependsOnlyOnTheSeed(t *testing.T) {
	for i := range tunnelCount {
		a, b := Generate(5, i, Focus{}), Generate(5, i, Focus{})
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("number %d differs between two calls", i)
		}
		data, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		var c Scenario
		if err := json.Unmarshal(data, &c); err != nil {
			t.Fatal(err)
		}
		if c.describe() != a.describe() || !slices.Equal(c.Steps, a.Steps) {
			t.Fatalf("number %d changes on its way through a file", i)
		}
	}
	if reflect.DeepEqual(Generate(5, 0, Focus{}).Steps, Generate(6, 0, Focus{}).Steps) &&
		reflect.DeepEqual(Generate(5, 1, Focus{}).Steps, Generate(6, 1, Focus{}).Steps) {
		t.Error("two seeds give the same scenarios")
	}
}

func TestImmediateDrainAndObsoleteReplay(t *testing.T) {
	s := Generate(1, 145, Focus{})
	if s.Minus || s.drain() != 0 {
		t.Fatalf("immediate drain: %+v", s)
	}
	s.Minus = true
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "old.json")
	for _, record := range []string{string(data), `{"record":{"scenario":` + string(data) + `}}`} {
		if err := os.WriteFile(path, []byte(record), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadScenario(path); err == nil || !strings.Contains(err.Error(), "HTTP-10") {
			t.Fatalf("obsolete replay: %v", err)
		}
	}
}

func TestSmallerScenariosWeighLess(t *testing.T) {
	for i := range 100 {
		s := Generate(1, i, Focus{})
		before := s.describe() + fmt.Sprint(s.Steps)
		for _, c := range smaller(s) {
			if weight(c) >= weight(s) {
				t.Fatalf("number %d: %v is not smaller than %v", i, c.Steps, s.Steps)
			}
		}
		if s.describe()+fmt.Sprint(s.Steps) != before {
			t.Fatalf("number %d was changed", i)
		}
	}
}

// direct is a record of a direct tunnel that opens after 1 ms.
func direct(events ...Event) *Record {
	r := &Record{Scenario: &Scenario{Mode: "direct", Link: "plain", Far: "accept", Request: "good"}}
	r.Events = append([]Event{
		{T: 0, Conn: "c", Kind: EvConnect, Text: "good"},
		{T: 1 * ms, Conn: "f1", Kind: EvConn},
		{T: 1 * ms, Conn: "c", Kind: EvHead, Num: 200, Text: "HTTP/1.1 200 OK\r\n\r\n"},
	}, events...)
	r.Events[0].T = 1 // 0 means that it did not happen
	return r
}

func upstream(events ...Event) *Record {
	r := &Record{Scenario: &Scenario{Mode: "upstream", Link: "plain", Far: "accept", Request: "good"}}
	r.Events = append([]Event{
		{T: 1, Conn: "c", Kind: EvConnect, Text: "good"},
		{T: 1 * ms, Conn: "f1", Kind: EvConn},
		{T: 1 * ms, Conn: "f1", Kind: EvAsk, Num: 1, Text: "CONNECT x token a"},
	}, events...)
	return r
}

func verdict(rec *Record, now time.Duration) (string, string) {
	worst, rule := Accepted, ""
	for _, f := range Limits(rec, now, 5*time.Second) {
		if rank(f.Verdict) > rank(worst) {
			worst, rule = f.Verdict, f.Rule
		}
	}
	return worst, rule
}

func TestLimits(t *testing.T) {
	sent := Event{T: 10 * ms, Conn: "c", Kind: EvSend, Dir: "up", Off: 5}
	arrives := func(at time.Duration) Event { return Event{T: at, Conn: "f1", Kind: EvArr, Dir: "up", Off: 5} }
	fin := Event{T: 10 * ms, Conn: "c", Kind: EvFin, Dir: "up"}
	silent := upstream()
	silent.Events = append(silent.Events, Event{T: LimitR + 5*ms, Conn: "c", Kind: EvHead, Num: 504,
		Text: "HTTP/1.1 504 X\r\nProxy-Status: spnego-proxy; error=connection_read_timeout\r\nContent-Length: 0\r\n\r\n"},
		Event{T: LimitR + 5*ms, Conn: "c", Kind: EvWhole}, Event{T: LimitR + 5*ms, Conn: "c", Kind: EvEnd, Dir: "down"},
		Event{T: LimitR + 5100*ms, Conn: "c", Kind: EvGone})
	hasty := upstream(Event{T: LimitR / 2, Conn: "c", Kind: EvHead, Num: 504,
		Text: "HTTP/1.1 504 X\r\nProxy-Status: spnego-proxy; error=connection_read_timeout\r\nContent-Length: 0\r\n\r\n"})
	for _, c := range []struct {
		name    string
		rec     *Record
		now     time.Duration
		verdict string
		rule    string
	}{
		{"a byte arrives", direct(sent, arrives(12*ms)), 100 * ms, Waiting, "TUNNEL-16"},
		{"a proxy that does nothing with a byte", direct(sent, took(200*ms, "up", 5, "arrived")), 1500 * ms, Rejected, "TUNNEL-12"},
		{"a byte that comes a little late", direct(sent, arrives(10*ms+Soft+100*ms)), 1200 * ms, Undecided, "TUNNEL-12"},
		{"a proxy that does nothing with an end", direct(fin), 1500 * ms, Rejected, "TUNNEL-14"},
		{"a tunnel that outlives T", direct(), LimitT + limitF + Hard + 10*ms, Rejected, "TUNNEL-16"},
		{"a blocked write hidden by reverse traffic", direct(
			Event{T: 5 * ms, Conn: "p", Kind: EvProbe, Dir: "down", Off: 9, Num: 4}, Event{T: LimitT, Conn: "c", Kind: EvSend, Dir: "up", Off: 1},
			Event{T: LimitT + ms, Conn: "f1", Kind: EvArr, Dir: "up", Off: 1}, Event{T: LimitT + Hard + 9*ms, Conn: "p", Kind: EvProbe, Dir: "down", Off: 9, Num: 9}),
			LimitT + Hard + 10*ms, Rejected, "TUNNEL-16"},
		{"a write that was blocked for less than T", direct(
			Event{T: 5 * ms, Conn: "p", Kind: EvProbe, Dir: "down", Off: 9, Num: 4}, Event{T: 900 * ms, Conn: "p", Kind: EvProbe, Dir: "down", Off: 9, Num: 9}),
			950 * ms, Waiting, "TUNNEL-16"},
		{"no answer at all", upstream(), LimitR + Hard + 10*ms, Rejected, "TUNNEL-6"},
		{"a refusal that the upstream cuts at once", upstream(
			Event{T: 5 * ms, Conn: "f1", Kind: EvReply, Text: "403te"}, at(6*ms, "f1", EvFin, "down", 0), at(8*ms, "c", EvReset, "down", 0)),
			LimitR + Hard, Accepted, ""},
		{"a refusal that is not passed on", upstream(Event{T: 5 * ms, Conn: "f1", Kind: EvReply, Text: "403te"}), LimitR, Rejected, "TUNNEL-6"},
		{"a refusal after an agreement that was read", upstream(
			Event{T: 5 * ms, Conn: "f1", Kind: EvReply, Text: "200"}, Event{T: 9 * ms, Conn: "f1", Kind: EvRst, Dir: "down", Text: "read"},
			Event{T: 12 * ms, Conn: "c", Kind: EvHead, Num: 502, Text: "HTTP/1.1 502 X\r\nProxy-Status: spnego-proxy; error=connection_terminated\r\nContent-Length: 0\r\n\r\n"}),
			13 * ms, Rejected, "TUNNEL-4"},
		{"held bytes after T", direct(Event{T: 3 * ms, Conn: "c", Kind: EvPause}, at(4*ms, "f1", EvSend, "down", 9),
			Event{T: 5 * ms, Conn: "p", Kind: EvProbe, Dir: "down", Off: 9, Num: 4}, at(LimitT+6*ms, "f1", EvReset, "up", 0),
			Event{T: LimitT + Soft + 300*ms, Conn: "c", Kind: EvResume}, at(LimitT+Soft+301*ms, "c", EvArr, "down", 9)),
			LimitT + Soft + 310*ms, Rejected, "TUNNEL-16"},
		{"R in time", silent, LimitR + 5200*ms, Accepted, ""},
		{"R too early", hasty, LimitR/2 + ms, Rejected, "TUNNEL-6"},
	} {
		got, rule := verdict(c.rec, c.now)
		if got != c.verdict || rule != c.rule && c.rule != "" {
			t.Errorf("%s: %s %s, want %s %s", c.name, got, rule, c.verdict, c.rule)
		}
	}
}

// model needs TLA2TOOLS, like the scripts in lab/spec/model.
func model(t *testing.T) *TLC {
	t.Helper()
	if os.Getenv("TLA2TOOLS") == "" {
		t.Skip("TLA2TOOLS is not set")
	}
	tlc, err := NewTLC(filepath.Join("..", "..", "spec", "model"))
	if err != nil {
		t.Fatal(err)
	}
	return tlc
}

func at(t time.Duration, conn, kind, dir string, off int64) Event {
	return Event{T: t, Conn: conn, Kind: kind, Dir: dir, Off: off}
}

func lateEnd(between Event) *Record {
	r := direct()
	if between.Kind == EvExit {
		r.Events = append(r.Events, at(2*ms, "p", EvSignal, "", 0))
	}
	r.Events = append(r.Events, at(3*ms, "c", EvSend, "up", 5), at(4*ms, "c", EvFin, "up", 0),
		at(5*ms, "c", EvRst, "up", 0), Event{T: 5*ms + ms/2, Conn: "p", Kind: EvLog, Text: "client_aborted"},
		between, at(7*ms, "f1", EvArr, "up", 5), at(8*ms, "f1", EvEnd, "up", 5))
	return r
}

// histories are records that TLC must explain (want is empty) or must not. The
// rule is the one that the event breaks.
var histories = []struct {
	name, want string
	rec        *Record
}{
	{"both directions and both ends", "", direct(
		at(2*ms, "c", EvSend, "up", 5), at(3*ms, "f1", EvArr, "up", 5), at(4*ms, "f1", EvSend, "down", 9), at(5*ms, "c", EvArr, "down", 9),
		at(6*ms, "c", EvFin, "up", 0), at(7*ms, "f1", EvEnd, "up", 0), at(8*ms, "f1", EvFin, "down", 0), at(9*ms, "c", EvEnd, "down", 0))},
	{"both connections closed on the first FIN", "TUNNEL-14", direct(
		at(6*ms, "c", EvFin, "up", 0), at(7*ms, "f1", EvEnd, "up", 0), at(8*ms, "c", EvEnd, "down", 0))},
	{"the end before the last bytes", "TUNNEL-14", direct(
		at(2*ms, "c", EvSend, "up", 5), at(3*ms, "f1", EvArr, "up", 3), at(4*ms, "c", EvFin, "up", 0), at(5*ms, "f1", EvEnd, "up", 0))},
	{"an end without a cause", "TUNNEL-16", direct(at(5*ms, "f1", EvEnd, "up", 0))},
	{"T passes", "", direct(at(LimitT+5*ms, "f1", EvReset, "up", 0), at(LimitT+5*ms, "c", EvReset, "down", 0),
		Event{T: LimitT + 6*ms, Conn: "p", Kind: EvLog, Text: "idle_timeout"})},
	{"T a little early", "", direct(at(LimitT-900*ms, "f1", EvReset, "up", 0), at(LimitT-900*ms, "c", EvReset, "down", 0))},
	{"T too early", "TUNNEL-16", direct(at(LimitT-1100*ms, "f1", EvReset, "up", 0), at(LimitT-1100*ms, "c", EvReset, "down", 0))},
	{"T a little early after the last byte", "", direct(at(1500*ms, "c", EvSend, "up", 5), at(1501*ms, "f1", EvArr, "up", 5),
		at(LimitT+600*ms, "f1", EvReset, "up", 0), at(LimitT+600*ms, "c", EvReset, "down", 0))},
	{"T ends a tunnel although a byte came", "TUNNEL-16", direct(at(1500*ms, "c", EvSend, "up", 5), at(1501*ms, "f1", EvArr, "up", 5),
		at(LimitT+400*ms, "f1", EvReset, "up", 0), at(LimitT+400*ms, "c", EvReset, "down", 0))},
	{"T ends a tunnel with FIN", "TUNNEL-16", direct(at(LimitT+5*ms, "f1", EvEnd, "up", 0), at(LimitT+5*ms, "c", EvEnd, "down", 0))},
	{"a wrong reason in the log", "TUNNEL-20", direct(at(2*ms, "c", EvRst, "up", 0), at(3*ms, "f1", EvReset, "up", 0),
		Event{T: 4 * ms, Conn: "p", Kind: EvLog, Text: "completed"})},
	{"an end that was passed on, and then a cut", "", direct(
		at(2*ms, "c", EvFin, "up", 0), at(3*ms, "f1", EvEnd, "up", 0), at(4*ms, "f1", EvRst, "down", 0), at(5*ms, "c", EvReset, "down", 0),
		Event{T: 6 * ms, Conn: "p", Kind: EvLog, Text: "remote_aborted"})},
	{"held bytes after an abort", "", direct(
		at(2*ms, "c", EvSend, "up", 5), at(3*ms, "c", EvRst, "up", 0), at(4*ms, "f1", EvArr, "up", 5), at(5*ms, "f1", EvReset, "up", 0))},
	{"an end in flight when the client aborts", "", direct(
		at(2*ms, "c", EvSend, "up", 5), at(3*ms, "c", EvFin, "up", 0), at(4*ms, "c", EvRst, "up", 0),
		Event{T: 5 * ms, Conn: "p", Kind: EvLog, Text: "client_aborted"}, at(6*ms, "f1", EvArr, "up", 5), at(7*ms, "f1", EvEnd, "up", 5))},
	{"a send while the end is in flight", "", lateEnd(at(6*ms, "f1", EvSend, "down", 5))},
	{"a signal while the end is in flight", "", lateEnd(at(6*ms, "p", EvSignal, "", 0))},
	{"an exit while the end is in flight", "", lateEnd(at(6*ms, "p", EvExit, "", 0))},
	{"no end to pass on before the log", "TUNNEL-15", direct(at(4*ms, "c", EvRst, "up", 0),
		Event{T: 5 * ms, Conn: "p", Kind: EvLog, Text: "client_aborted"}, at(7*ms, "f1", EvEnd, "up", 0))},
	{"an abort passed on as an end", "TUNNEL-15", direct(at(3*ms, "c", EvRst, "up", 0), at(5*ms, "f1", EvEnd, "up", 0))},
	{"early bytes before the 200", "TUNNEL-10", upstream(
		at(2*ms, "c", EvSend, "up", 5), at(3*ms, "f1", EvArr, "up", 5))},
	{"an agreement answered with 502", "TUNNEL-5", upstream(
		Event{T: 2 * ms, Conn: "f1", Kind: EvReply, Text: "200bad"}, at(3*ms, "f1", EvEnd, "up", 0),
		Event{T: 4 * ms, Conn: "c", Kind: EvHead, Num: 502, Text: "HTTP/1.1 502 X\r\nProxy-Status: spnego-proxy; error=http_protocol_error\r\n\r\n"})},
	{"wrong cause after interim and FIN", "TUNNEL-6", upstream(reply(2*ms, "f1", "103te"),
		at(3*ms, "f1", EvFin, "down", 0), says(4*ms, 502, "Proxy-Status: spnego-proxy; error=http_protocol_error"))},
	{"a CONNECT sent again after a loss", "TUNNEL-7", upstream(
		at(2*ms, "f1", EvFin, "down", 0), at(3*ms, "f2", EvConn, "", 0), Event{T: 3 * ms, Conn: "f2", Kind: EvAsk, Num: 2})},
	{"a challenge and a second CONNECT", "", upstream(
		Event{T: 2 * ms, Conn: "f1", Kind: EvReply, Text: "407"}, at(2*ms, "f1", EvRest, "", 0),
		at(3*ms, "f2", EvConn, "", 0), Event{T: 3 * ms, Conn: "f2", Kind: EvAsk, Num: 2},
		Event{T: 4 * ms, Conn: "f2", Kind: EvReply, Text: "200"}, Event{T: 5 * ms, Conn: "c", Kind: EvHead, Num: 200, Text: "HTTP/1.1 200 OK\r\n\r\n"},
		at(6*ms, "f1", EvEnd, "up", 0))},
	{"a challenge that is refused", "TUNNEL-7", upstream(
		Event{T: 2 * ms, Conn: "f1", Kind: EvReply, Text: "407"}, at(2*ms, "f1", EvRest, "", 0),
		Event{T: 4 * ms, Conn: "c", Kind: EvHead, Num: 502, Text: "HTTP/1.1 502 X\r\nProxy-Status: spnego-proxy; error=proxy_internal_error; received-status=407\r\n\r\n"})},
	{"a cause of the connection after two challenges", "TUNNEL-5", challenged("dns_error; received-status=407")},
	{"two challenges", "", challenged("proxy_internal_error; received-status=407")},
	{"S passes while the upstream sends 103", "", withSetup(upstream(reply(2*time.Second, "f1", "103"),
		says(LimitS+2*ms, 504, "Proxy-Status: spnego-proxy; error=http_response_timeout")))},
	{"S passes while the upstream sends 103, and a token is named", "TUNNEL-6", withSetup(upstream(reply(2*time.Second, "f1", "103"),
		says(LimitS+2*ms, 504, "Proxy-Status: spnego-proxy; error=proxy_internal_error")))},
	{"S passes, and the refusal names the 407", "TUNNEL-6", withSetup(upstream(reply(2*time.Second, "f1", "407"), at(2*time.Second, "f1", EvRest, "", 0),
		at(2*time.Second+ms, "f2", EvConn, "", 0), Event{T: 2*time.Second + ms, Conn: "f2", Kind: EvAsk, Num: 2},
		says(LimitS+2*ms, 502, "Proxy-Status: spnego-proxy; error=proxy_internal_error; received-status=407")))},
	{"S passes just after the first CONNECT", "", withSetup(upstreamAt(LimitS-500*ms,
		says(LimitS+2*ms, 504, "Proxy-Status: spnego-proxy; error=proxy_internal_error")))},
	{"a refusal without its last piece", "TUNNEL-9", upstream(reply(2*ms, "f1", "403"), at(2*ms, "f1", EvBody, "", 5), at(3*ms, "f1", EvBody, "", 10), at(3*ms, "f1", EvBodyEnd, "", 0),
		says(4*ms, 403), at(5*ms, "c", EvRefBody, "", 5), at(5*ms, "c", EvWhole, "", 5))},
	{"a whole refusal", "", upstream(reply(2*ms, "f1", "403"), at(2*ms, "f1", EvBody, "", 5), at(3*ms, "f1", EvBody, "", 10), at(3*ms, "f1", EvBodyEnd, "", 0),
		says(4*ms, 403), at(5*ms, "c", EvRefBody, "", 10), at(5*ms, "c", EvWhole, "", 10))},
	{"S passes after a challenge", "", withSetup(upstream(
		Event{T: LimitS - 9*ms, Conn: "f1", Kind: EvReply, Text: "407"}, at(LimitS-9*ms, "f1", EvRest, "", 0),
		Event{T: LimitS - 8*ms, Conn: "f1", Kind: EvAsk, Num: 2},
		Event{T: LimitS + 2*ms, Conn: "c", Kind: EvHead, Num: 504, Text: "HTTP/1.1 504 X\r\nProxy-Status: spnego-proxy; error=http_response_timeout\r\n\r\n"}))},
	{"S before its time", "TUNNEL-6", withSetup(upstream(
		Event{T: LimitS - 1100*ms, Conn: "c", Kind: EvHead, Num: 504, Text: "HTTP/1.1 504 X\r\nProxy-Status: spnego-proxy; error=http_response_timeout\r\n\r\n"}))},
	{"an admitted CONNECT after the signal", "", upstream(at(2*ms, "p", EvSignal, "", 0),
		Event{T: 5 * ms, Conn: "f1", Kind: EvReply, Text: "200"}, Event{T: 6 * ms, Conn: "c", Kind: EvHead, Num: 200, Text: "HTTP/1.1 200 OK\r\n\r\n"})},
	{"the signal refuses an admitted CONNECT", "TUNNEL-17", upstream(at(2*ms, "p", EvSignal, "", 0),
		Event{T: 5 * ms, Conn: "c", Kind: EvHead, Num: 503, Text: "HTTP/1.1 503 X\r\nProxy-Status: spnego-proxy; error=connection_terminated\r\n\r\n"})},
	{"a cut refusal that looks whole", "TUNNEL-9", upstream(
		Event{T: 2 * ms, Conn: "f1", Kind: EvReply, Text: "403close"}, Event{T: 3 * ms, Conn: "c", Kind: EvHead, Num: 403, Text: "HTTP/1.1 403 No\r\n\r\n"},
		at(4*ms, "f1", EvRst, "down", 0), Event{T: 5 * ms, Conn: "c", Kind: EvWhole, Text: "close"})},
	{"a 504 beside a refusal that comes just then", "", upstream(
		Event{T: LimitR + 9*ms, Conn: "f1", Kind: EvReply, Text: "403close"}, Event{T: LimitR + 9*ms, Conn: "f1", Kind: EvBody, Off: 15},
		Event{T: LimitR + 10*ms, Conn: "c", Kind: EvHead, Num: 504, Text: "HTTP/1.1 504 X\r\nContent-Length: 197\r\nProxy-Status: spnego-proxy; error=connection_read_timeout\r\n\r\n"},
		at(LimitR+10*ms, "f1", EvEnd, "up", 0),
		Event{T: LimitR + 11*ms, Conn: "c", Kind: EvRefBody, Off: 197}, Event{T: LimitR + 11*ms, Conn: "c", Kind: EvWhole, Text: "length"})},
	{"the signal and D", "", direct(
		at(2*ms, "p", EvSignal, "", 0), at(2*ms+LimitD, "f1", EvReset, "up", 0), at(3*ms+LimitD, "p", EvExit, "", 0))},
	{"an exit before D", "TUNNEL-17", direct(at(2*ms, "p", EvSignal, "", 0), at(9*ms, "p", EvExit, "", 0))},
}

// challenged is a CONNECT that has met two challenges, and its 502.
func challenged(status string) *Record {
	return upstream(reply(2*ms, "f1", "407"), at(2*ms, "f1", EvRest, "", 0), ask(3*ms, "f1", 2, "b"),
		reply(4*ms, "f1", "407"), at(4*ms, "f1", EvRest, "", 0), says(5*ms, 502, "Proxy-Status: spnego-proxy; error="+status))
}

// upstreamAt is an exchange whose CONNECT reaches the upstream proxy late.
func upstreamAt(t time.Duration, events ...Event) *Record {
	r := upstream(events...)
	r.Events[1].T, r.Events[2].T = t, t
	return r
}

func withSetup(r *Record) *Record {
	r.Scenario.Setup = true
	return r
}

// The differences take out what they name and nothing else.
func TestKnownDifferencesExcuse(t *testing.T) {
	tlc := model(t)
	fin := direct(at(3*ms, "c", EvRst, "up", 0), at(5*ms, "f1", EvEnd, "up", 0))
	early := direct(at(3*ms, "c", EvRst, "up", 0), at(5*ms, "f1", EvEnd, "up", 0), at(6*ms, "c", EvArr, "down", 3))
	js, err := Judge(t.Context(), tlc, []*Record{fin, early}, 5*time.Second, Differences)
	if err != nil {
		t.Fatal(err)
	}
	if js[0].Verdict != Accepted || !slices.Contains(js[0].Known, "cut-fin") {
		t.Errorf("a FIN after a cut: %s %v %v", js[0].Verdict, js[0].Known, js[0].Findings)
	}
	if js[1].Verdict != Rejected || js[1].Unmet != 6 {
		t.Errorf("a byte from nowhere beside it: %s, event %d", js[1].Verdict, js[1].Unmet)
	}
	js, err = Judge(t.Context(), tlc, []*Record{fin}, 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if js[0].Verdict != Rejected {
		t.Errorf("without the difference: %s", js[0].Verdict)
	}
}

// Beside what a switch excuses there is a fault that it must not excuse, and the
// report names the fewest switches that explain a recording. All are on.
func TestSwitchesOfTheTunnel(t *testing.T) {
	tlc := model(t)
	tls12 := func(events ...Event) *Record {
		r := upstream(append([]Event{reply(2*ms, "f1", "200"), says(3*ms, 200)}, events...)...)
		r.Scenario.Link = "tls12"
		return r
	}
	upEnd := func(t time.Duration, off int64) []Event {
		return []Event{at(4*ms, "c", EvSend, "up", 5), at(5*ms, "f1", EvArr, "up", off), at(6*ms, "c", EvFin, "up", 0), at(t, "f1", EvEnd, "up", off)}
	}
	const met407 = "Proxy-Status: spnego-proxy; error=proxy_internal_error; received-status=407"
	line := func(t time.Duration, reason string) Event { return Event{T: t, Conn: "p", Kind: EvLog, Text: reason} }
	cut := func(more ...Event) *Record { // T ends a silent tunnel
		return direct(append([]Event{at(LimitT+5*ms, "f1", EvReset, "up", 0), at(LimitT+5*ms, "c", EvReset, "down", 0),
			at(LimitT+5*ms, "c", EvGone, "", 0), at(LimitT+5*ms, "f1", EvGone, "", 0)}, append(more, at(LimitT+2*time.Second, "-", EvDone, "", 0), at(LimitT+3*time.Second, "p", EvOver, "", 0))...)...)
	}
	list := []struct {
		name  string
		rec   *Record
		known []string // nil: rejected
		rule  string
	}{
		{"TLS 1.2: sent after the client saw the end", tls12(at(4*ms, "f1", EvFin, "down", 0), at(5*ms, "c", EvEnd, "down", 0), at(6*ms, "c", EvSend, "up", 5), at(7*ms, "f1", EvArr, "up", 5)), nil, "TUNNEL-14"},
		{"TLS 1.2: already in flight", tls12(at(3*ms, "c", EvSend, "up", 5), at(4*ms, "f1", EvFin, "down", 0), at(5*ms, "c", EvEnd, "down", 0), at(7*ms, "f1", EvArr, "up", 5)), []string{}, ""},
		{"unusable 407", upstream(reply(2*ms, "f1", "407bad"), says(3*ms, 502, met407)), nil, "TUNNEL-5"},
		{"tls12-client-end", tls12(upEnd(7*ms, 5)...), []string{"tls12-client-end"}, ""},
		{"tls12-client-end: the end overtakes bytes", tls12(upEnd(7*ms, 3)...), nil, "TUNNEL-14"},
		{"tls12-client-end: the end is passed on before it came", tls12(at(4*ms, "f1", EvEnd, "up", 0), at(8*ms, "c", EvFin, "up", 0)), nil, "TUNNEL-16"},
		{"two switches fit, and one is enough", tls12(upEnd(LimitT+20*ms, 5)...), []string{"tls12-client-end"}, ""},
		{"cut-fin", direct(at(3*ms, "c", EvRst, "up", 0), at(5*ms, "f1", EvEnd, "up", 0)), []string{"cut-fin"}, ""},
		{"final-drain: late FIN cannot explain an early idle log", direct(
			at(2*ms, "p", EvSignal, "", 0), at(2*ms, "f1", EvPause, "down", 0), at(3*ms, "c", EvFin, "up", 0),
			line(4*ms, "idle_timeout"), at(LimitT+3*ms, "f1", EvResume, "down", 0),
			at(LimitT+4*ms, "f1", EvEnd, "up", 0), at(LimitD+5*ms, "p", EvExit, "", 0)), nil, "TUNNEL-20"},
		{"cut and exit need no shorter refusal drain", direct(at(3*ms, "c", EvRst, "up", 0), at(5*ms, "f1", EvEnd, "up", 0), at(8*ms, "p", EvSignal, "", 0), at(10*ms+LimitD, "p", EvExit, "", 0)), []string{"tunnel-log", "cut-fin"}, ""},
		{"cut-fin: a reset loses bytes", direct(at(ms, "c", EvPause, "up", 0), at(2*ms, "f1", EvSend, "down", 9000), at(3*ms, "c", EvArr, "down", 4000), Event{T: LimitT + 5*ms, Conn: "c", Kind: EvTCP, Off: 4000, Num: 9000}, at(LimitT+5*ms, "c", EvReset, "down", 0), at(LimitT+5*ms, "c", EvGone, "", 0)), nil, "TUNNEL-16"},
		{"cut-fin: a FIN before T", direct(at(1500*ms, "f1", EvEnd, "up", 0)), nil, "TUNNEL-16"},
		{"second-connect", upstream(reply(2*ms, "f1", "407"), at(2*ms, "f1", EvRest, "", 0), says(3*ms, 502, met407)), []string{"second-connect"}, ""},
		{"second-connect: a third CONNECT", upstream(reply(2*ms, "f1", "407"), at(2*ms, "f1", EvRest, "", 0), ask(3*ms, "f1", 2, "b"), reply(4*ms, "f1", "407"),
			at(4*ms, "f1", EvRest, "", 0), ask(5*ms, "f1", 3, "c")), nil, "TUNNEL-7"},
		{"second-connect: another cause is named", upstream(reply(2*ms, "f1", "407"), at(2*ms, "f1", EvRest, "", 0), says(3*ms, 502, "Proxy-Status: spnego-proxy; error=connection_terminated")), nil, "TUNNEL-5"},
		{"tunnel-log", cut(), []string{"tunnel-log"}, ""},
		{"tunnel-log: a line with another reason", cut(line(LimitT+6*ms, "completed")), nil, "TUNNEL-20"},
		{"tunnel-log: two lines", cut(line(LimitT+6*ms, "idle_timeout"), line(LimitT+7*ms, "idle_timeout")), nil, "TUNNEL-20"},
	}
	recs := make([]*Record, len(list))
	for i, c := range list {
		recs[i] = c.rec
	}
	js, err := Judge(t.Context(), tlc, recs, limitF, Differences)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range list {
		switch j := js[i]; {
		case c.known == nil && (j.Verdict != Rejected || !slices.Contains(j.Rules(), c.rule)):
			t.Errorf("%s: %s with %v, %+v, want %s", c.name, j.Verdict, j.Known, j.Findings, c.rule)
		case c.known != nil && (j.Verdict != Accepted || !slices.Equal(j.Known, c.known)):
			t.Errorf("%s: %s with %v, %+v, want %v", c.name, j.Verdict, j.Known, j.Findings, c.known)
		}
	}
}

func TestModelJudgesHistories(t *testing.T) {
	tlc := model(t)
	for _, mode := range []string{"direct", "upstream"} {
		var recs []recording
		var which []int
		for i, h := range histories {
			if h.rec.Scenario.Mode == mode {
				recs, which = append(recs, abstract(h.rec, 5*time.Second)), append(which, i)
			}
		}
		got, err := tlc.Explain(t.Context(), mode, "plain", recs)
		if err != nil {
			t.Fatal(err)
		}
		for n, i := range which {
			h, rule := histories[i], ""
			if !got[n].accepted() {
				rule = unexplained(h.rec, recs[n].outs[got[n].Got]).Rule
			}
			if rule != h.want {
				t.Errorf("%s: got %q, want %q (explained %d of %d)", h.name, rule, h.want, got[n].Got, got[n].Want)
			}
		}
	}
}

func TestModuleIsFaithful(t *testing.T) {
	tlc := model(t)
	for _, mode := range []string{"direct", "upstream"} {
		var recs []recording
		for _, h := range histories {
			if h.rec.Scenario.Mode == mode {
				recs = append(recs, abstract(h.rec, 5*time.Second))
			}
		}
		cfg := fmt.Sprintf(tunnelConfig, mode, "plain") + "PROPERTY Faithful\nINVARIANT SafeAll\n"
		if _, err := tlc.run(t.Context(), tunnelModule(recs), cfg, len(recs)); err != nil {
			t.Errorf("%s: %v", mode, err)
		}
	}
}

// A TLC that breaks off must never look like a verdict.
func TestBrokenModuleIsAnError(t *testing.T) {
	tlc := model(t)
	good, _ := planted("direct")
	good.outs[0].kind = "nonsense \x00"
	if _, err := tlc.run(t.Context(), tunnelModule([]recording{good})+"garbage", fmt.Sprintf(tunnelConfig, "nowhere", "plain")+"INVARIANT Missing\n", 1); err == nil {
		t.Fatal("no error")
	}
}
