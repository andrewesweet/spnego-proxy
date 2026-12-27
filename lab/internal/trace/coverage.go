package trace

import (
	"fmt"
	"strings"
)

// States lists the interesting states in the order of the report. A run that
// never reaches one of them has said nothing about it.
var States = []string{
	"tunnel open", "client bytes before the answer", "client's end before the answer", "banner in the write of the 200",
	"client's end passed on alone", "far end passed on alone", "both ends passed on",
	"client aborts before the answer", "client aborts an open tunnel", "far side aborts an open tunnel",
	"abort while the proxy holds bytes", "held bytes delivered after an abort", "a side stops reading and the proxy is blocked",
	"other direction moves while one is blocked", "T ends a silent tunnel", "T ends a blocked write",
	"interim response", "challenge, then a second CONNECT", "challenge, then a refusal",
	"upstream's refusal whole", "upstream's refusal cut", "unusable answer", "lost before the answer",
	"R passes", "C passes", "refused by TUNNEL-1 to 3", "far side cannot be reached", "TLS to the upstream fails",
	"signal before the answer", "signal in an open tunnel", "D ends the process", "a request after the signal",
	"two inputs within 1 ms", "an input within 5 ms of a limit",
}

// coverage names the states that a record reached.
func coverage(rec *Record) map[string]bool {
	tl := newTimeline(rec, rec.Events[len(rec.Events)-1].T)
	out := map[string]bool{}
	set := func(name string, ok bool) {
		if ok {
			out[name] = true
		}
	}
	answered := tl.head != nil
	open := tl.open()
	before := func(t, u int64) bool { return t != 0 && (u == 0 || t < u) }
	head := int64(0)
	if answered {
		head = int64(tl.head.T)
	}
	set("tunnel open", open)
	if s := tl.send["up"]; len(s) > 0 {
		set("client bytes before the answer", before(int64(s[0].T), head))
	}
	set("client's end before the answer", before(int64(tl.fin["up"]), head))
	client, far := tl.rst["c"], tl.rst[tl.far()]
	// The lab always resets a client that is left over at the end.
	n := len(rec.Events)
	last := client != 0 && !hasStep(rec.Scenario, "client", "rst")
	for i, e := range rec.Events {
		if e.Kind == EvReply && classOf(e.Text) == "agreement" && i+1 < n && rec.Events[i+1].Kind == EvSend && rec.Events[i+1].T-e.T < 1e6 {
			set("banner in the write of the 200", true)
		}
		set("interim response", e.Kind == EvReply && classOf(e.Text) == "interim")
		set("unusable answer", e.Kind == EvReply && classOf(e.Text) == "unusable")
	}
	up, down := tl.seenEnd[tl.far()], tl.seenEnd["c"]
	if open {
		set("client's end passed on alone", up.Kind == EvEnd && tl.fin["up"] != 0 && (tl.fin["down"] == 0 || up.T < tl.fin["down"]))
		set("far end passed on alone", down.Kind == EvEnd && tl.fin["down"] != 0 && (tl.fin["up"] == 0 || down.T < tl.fin["up"]))
		set("both ends passed on", up.Kind == EvEnd && down.Kind == EvEnd && tl.fin["up"] != 0 && tl.fin["down"] != 0)
		set("client aborts an open tunnel", client != 0)
		set("far side aborts an open tunnel", far != 0 && (client == 0 || far < client))
		for i, p := range tl.probes {
			if p.Off <= p.Num {
				continue
			}
			set("a side stops reading and the proxy is blocked", true)
			abort := tl.rst[tl.sender(p.Dir)]
			if abort > p.T && (i+1 == len(tl.probes) || tl.probes[i+1].T > abort) && !(last && p.Dir == "up") {
				set("abort while the proxy holds bytes", true)
				if a := tl.arr[p.Dir]; len(a) > 0 && a[len(a)-1].Off >= p.Off {
					set("held bytes delivered after an abort", true)
				}
			}
			for _, a := range tl.arr[map[string]string{"up": "down", "down": "up"}[p.Dir]] {
				set("other direction moves while one is blocked", a.T > p.T && tl.pausedAt[tl.receiver(p.Dir)] != 0 && (tl.resumed[tl.receiver(p.Dir)] == 0 || a.T < tl.resumed[tl.receiver(p.Dir)]))
			}
		}
		for _, f := range tl.idle() {
			gone := earliest(tl.gone["c"], tl.gone[tl.far()])
			if gone != 0 && gone >= f.At-Early && (client == 0 || gone < client) && far == 0 && tl.exit == 0 {
				set("T ends a silent tunnel", strings.Contains(f.Text, "silent"))
				set("T ends a blocked write", strings.Contains(f.Text, "blocked"))
			}
		}
	}
	set("client aborts before the answer", client != 0 && !last && before(int64(client), head))
	classes := fmt.Sprint(tl.classes())
	if strings.Contains(classes, "challenge") {
		set("challenge, then a second CONNECT", len(tl.asks) > 1)
		set("challenge, then a refusal", len(tl.asks) == 1 && answered && !open)
	}
	if answered && !open {
		h := parseHead(tl.head.Text)
		cause := h.fields.Get("Proxy-Status")
		if strings.Contains(classes, "refusal") && h.status == 403 {
			set("upstream's refusal whole", tl.whole != nil)
			set("upstream's refusal cut", tl.whole == nil && down.T != 0)
		}
		set("lost before the answer", strings.Contains(cause, "connection_terminated"))
		set("R passes", strings.Contains(cause, "connection_read_timeout"))
		set("C passes", strings.Contains(cause, "connection_timeout"))
		set("refused by TUNNEL-1 to 3", rec.Scenario.Request != "good" && rec.Scenario.Request != "zero")
		set("far side cannot be reached", rec.Scenario.Far == "refuse" || rec.Scenario.Far == "nxdomain")
		set("TLS to the upstream fails", rec.Scenario.Far == "badcert" || rec.Scenario.Far == "nottls")
	}
	if tl.signal != 0 {
		set("signal before the answer", !answered || tl.signal < tl.head.T)
		set("signal in an open tunnel", open && tl.head.T < tl.signal)
		set("D ends the process", tl.exit > tl.signal+LimitD-Early)
		set("a request after the signal", hasStep(rec.Scenario, "client", "late"))
	}
	var prev *Event
	for i, e := range rec.Events {
		if !isInput(e.Kind) {
			continue
		}
		if prev != nil && prev.Kind != EvConnect && (e.Conn != prev.Conn || e.Kind != prev.Kind) && e.T-prev.T < 1e6 {
			set("two inputs within 1 ms", true)
		}
		prev = &rec.Events[i]
	}
	for _, s := range rec.Scenario.Steps {
		for _, l := range []int64{int64(LimitR), int64(LimitT)} {
			if d := int64(s.Gap) - l; d > -5e6 && d < 5e6 {
				set("an input within 5 ms of a limit", true)
			}
		}
	}
	return out
}

func hasStep(s *Scenario, who, op string) bool {
	for _, st := range s.Steps {
		if st.Who == who && st.Op == op {
			return true
		}
	}
	return false
}
