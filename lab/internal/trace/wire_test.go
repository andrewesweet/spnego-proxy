package trace

import (
	"slices"
	"testing"
	"time"
)

func TestRefusalParameters(t *testing.T) {
	const good = "error=proxy_internal_error"
	for _, c := range []struct {
		params     string
		denied, ok bool
	}{
		{`details="part, a; error=bogus"; ` + good, false, true},
		{`details="error=proxy_internal_error"; error=connection_refused`, false, false},
		{good + "2", false, false},
		{"other-" + good, false, false},
		{good + `; details="received-status=407"`, false, true},
		{good + `; details="received-status=407"`, true, false},
		{good + "; received-status=4070", true, false},
		{good + "; received-status=407", true, true},
		{good + ", spnego-proxy; error=connection_refused", false, false},
	} {
		e := says(ms, 502, "Proxy-Status: spnego-proxy; "+c.params)
		if !c.denied {
			e = says(ms, 503, "Retry-After: 1\r\nProxy-Status: spnego-proxy; "+c.params)
		}
		if fs := refusalText(e, c.denied, false); (len(fs) == 0) != c.ok {
			t.Errorf("%s (407 %v): %v", c.params, c.denied, fs)
		}
	}
	e := says(ms, 502, `Proxy-Status: spnego-proxy; details="part, \"error=bogus\"; error=wrong"; error=http_protocol_error`)
	if cause := refusalCause(upstream(), e); cause != "http_protocol_error" {
		t.Errorf("cause %s", cause)
	}
	e = says(ms, 403, `Proxy-Status: spnego-proxy; details="received-status=403"`)
	tl := newTimeline(upstream(reply(ms, "f1", "403"), e), ms)
	if fs := tl.fields(); len(fs) == 0 {
		t.Error("details cannot stand for received-status")
	}
}

func TestConnectComparesTokenBytes(t *testing.T) {
	for _, c := range []struct {
		auth string
		ok   bool
	}{
		{"Negotiate", false}, {"Basic Yg==", false}, {"Negotiate !!!", false},
		{"nEgOtIaTe  YQ==", false}, {"nEgOtIaTe  Yg==", true},
	} {
		x := &exchange{target: "x1.test:443", rec: newRecord(&Scenario{}, 1)}
		f := &farSide{x: x, link: &link{}, name: "f1"}
		x.far = []*farSide{f}
		for _, v := range []string{"Negotiate YQ==", c.auth} {
			f.ask("CONNECT x1.test:443 HTTP/1.1\r\nProxy-Authorization: " + v + "\r\n\r\n")
		}
		if fs := newTimeline(x.rec, time.Second).fields(); (len(fs) == 0) != c.ok {
			t.Errorf("%s: %v", c.auth, fs)
		}
	}
}

func TestRefusalMarkers(t *testing.T) {
	for _, raw := range []string{
		"Content-Length: 5\r\n\r\nalice",
		"Content-Length: 9\r\n\r\n%61l%69ce",
		"Content-Length: 8\r\n\r\nYWxpY2U=",
		"Transfer-Encoding: chunked\r\n\r\n2\r\nal\r\n3\r\nice\r\n0\r\n\r\n",
		"Transfer-Encoding: chunked\r\n\r\n0\r\nX-Info: alice\r\n\r\n",
	} {
		e := Event{Num: 504, Text: "HTTP/1.1 504 Timeout\r\nProxy-Status: p; error=proxy_internal_error\r\n" + raw}
		if fs := refusalText(e, false, true); len(fs) != 1 || fs[0].Rule != "BREAKER-14" {
			t.Errorf("%q: %v", raw, fs)
		}
	}
}

func TestRepeatedGrantIsNotAReplacement(t *testing.T) {
	a := life1("right", 3).arrive(1).success(1)
	a.add(Event{Conn: "k", Kind: EvSaid, Num: 4, Text: "service", Ticket: a.service, End: time.Hour}).add(Event{Conn: "k", Kind: EvRead, Num: 4})
	a.wait(2 * time.Second).arrive(2).served(2)
	if fs := breakerLimits(a.rec); slices.ContainsFunc(fs, func(f Finding) bool { return f.Rule == "BREAKER-10" }) {
		t.Fatal(fs)
	}
}

func TestBreakerResponseFraming(t *testing.T) {
	const head = "HTTP/1.1 500 Refused\r\nProxy-Status: p; error=proxy_configuration_error\r\n"
	const interim = "HTTP/1.1 103 Hints\r\nX-Info: alice\r\n\r\n"
	const chunks = head + "Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Info: public\r\n\r\n"
	if !complete([]byte(chunks)) || complete([]byte(chunks[:len(chunks)-1])) {
		t.Error("must stop at the end of the trailers")
	}
	e := Event{Conn: "c1", Num: 500, Kind: EvHead, Text: interim + head + "Content-Length: 0\r\n\r\n"}
	if fs := refusalText(e, false, false); len(fs) != 1 || fs[0].Rule != "BREAKER-14" {
		t.Errorf("interim field: %v", fs)
	}
	e.Text = head + "X-Lab: 1\r\nContent-Length: 5\r\n\r\nalice"
	if fromLab(e) {
		t.Error("the lab did not send a 500")
	}
}

func TestMalformedRefusalSize(t *testing.T) {
	for _, raw := range []string{"Content-Length: -1", "Content-Length: nope", "Transfer-Encoding: chunked"} {
		b := newBody(parseHead("HTTP/1.1 403 Forbidden\r\n" + raw + "\r\n\r\n"))
		if b.bad == "" {
			b.take([]byte("-1\r\nx\r\n"))
		}
		if b.bad == "" || b.whole {
			t.Errorf("%s: %+v", raw, b)
		}
	}
}

func TestSlowBodyCannotHideEarly504(t *testing.T) {
	a := life1("right", 3).arrive(1)
	a.rec.Scenario.Setup = true
	a.wait(LimitS + time.Second).add(Event{Conn: "c1", Kind: EvHead, Num: 504, T0: 20 * ms, Text: "HTTP/1.1 504 Timeout\r\nProxy-Status: p; error=proxy_internal_error\r\n\r\n"})

	if !slices.ContainsFunc(breakerLimits(a.rec), func(f Finding) bool { return f.Text == "a 504 before S has passed" }) {
		t.Error("the early 504 escaped")
	}
}

func TestForbiddenRefusalFields(t *testing.T) {
	for field, rule := range map[string]string{"Proxy-Authenticate": "BREAKER-12", "Retry-After": "BREAKER-13"} {
		e := says(ms, 500, "Proxy-Status: spnego-proxy; error=proxy_configuration_error\r\n"+field+":\r\n"+field+": 1")
		if fs := refusalText(e, false, false); len(fs) != 1 || fs[0].Rule != rule {
			t.Errorf("%s: %v", field, fs)
		}
	}
}

func TestForbiddenTunnelFields(t *testing.T) {
	for field, rule := range map[string]string{
		"Proxy-Authenticate": "TUNNEL-7", "Proxy-Authentication-Info": "TUNNEL-7",
		"Content-Length": "TUNNEL-4", "Transfer-Encoding": "TUNNEL-4",
	} {
		r := upstream(reply(ms, "f1", "200"), says(2*ms, 200, field+":"))
		if fs := newTimeline(r, 3*ms).fields(); len(fs) != 1 || fs[0].Rule != rule {
			t.Errorf("%s: %v", field, fs)
		}
	}
}
