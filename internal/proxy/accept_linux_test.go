package proxy

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

type clientScript struct {
	name  string
	parts []string
	end   func(conn net.Conn)
}

const (
	scriptConnect = "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n"
	scriptGet     = "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n"
)

var clientScripts = []clientScript{
	{name: "CONNECT", parts: []string{scriptConnect}},
	{name: "CONNECT in two parts", parts: []string{scriptConnect[:20], scriptConnect[20:]}},
	{name: "CONNECT behind an empty line", parts: []string{"\r\n" + scriptConnect}},
	{name: "CONNECT with early data and an end", parts: []string{scriptConnect + "early"}, end: func(c net.Conn) { _ = closeWrite(c) }},
	{name: "CONNECT to a closed port", parts: []string{"CONNECT a.example:25 HTTP/1.1\r\nHost: a.example:25\r\n\r\n"}},
	{name: "CONNECT without a port", parts: []string{"CONNECT a.example HTTP/1.1\r\nHost: a.example\r\n\r\n"}},
	{name: "CONNECT with two Host fields", parts: []string{"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\nHost: b\r\n\r\n"}},
	{name: "two GET", parts: []string{scriptGet, "", scriptGet}},
	{name: "two GET at once", parts: []string{scriptGet + scriptGet}},
	{name: "GET and then CONNECT", parts: []string{scriptGet, "", scriptConnect}},
	{name: "POST with a late body", parts: []string{"POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\nContent-Length: 4\r\n\r\n", "body"}},
	{name: "part of a request and an end", parts: []string{scriptGet[:30]}, end: func(c net.Conn) { _ = closeWrite(c) }},
	{name: "part of a request and silence", parts: []string{scriptGet[:30]}},
	{name: "silence", parts: nil},
	{name: "an end at once", parts: nil, end: func(c net.Conn) { _ = closeWrite(c) }},
	{name: "not HTTP", parts: []string{"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\r\n\r\n"}},
	{name: "a long head", parts: []string{"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nX: " + strings.Repeat("x", 70000) + "\r\n\r\n"}},
}

func TestAcceptInLoopMatchesGeneralPath(t *testing.T) {
	const limit = 300 * time.Millisecond
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		r := newHeadReader(conn)
		for {
			req, err := r.readRequest()
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n"+map[bool]string{true: "\r\nhello", false: "Content-Length: 2\r\n\r\nok"}[req.Method == "CONNECT"])
			if req.Method == "CONNECT" {
				_, _ = io.Copy(conn, r)
				return
			}
		}
	})
	var proxies [2]string
	for i := range proxies {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		proxies[i] = l.Addr().String()
		if i == 1 {
			l = struct{ net.Listener }{l}
		}
		cfg := defaultTestConfig(upstream.Addr(), &stubTokenProvider{token: "tok"})
		cfg.ReadTimeout, cfg.ConnectPorts = limit, []string{"443"}
		ctx, cancel := context.WithCancel(t.Context())
		served := make(chan struct{})
		go func() { defer close(served); Serve(ctx, l, cfg, rawIOTimeout) }()
		t.Cleanup(func() { cancel(); waitServe(t, served, rawIOTimeout) })
	}
	for _, script := range clientScripts {
		t.Run(script.name, func(t *testing.T) {
			t.Parallel()
			var seen [2]string
			for i, proxy := range proxies {
				seen[i] = testTime.ReplaceAllString(runClientScript(t, proxy, script, limit), "")
			}
			if seen[0] != seen[1] {
				t.Errorf("the loop gave\n%.1000q\nand the general path\n%.1000q", seen[0], seen[1])
			}
		})
	}
}

func runClientScript(t *testing.T, proxy string, script clientScript, limit time.Duration) string {
	t.Helper()
	conn := dialRawClient(t, proxy)
	defer conn.Close() //nolint:errcheck // end of the script
	start := time.Now()
	for i, part := range script.parts {
		if i > 0 {
			time.Sleep(20 * time.Millisecond)
		}
		_, _ = io.WriteString(conn, part)
	}
	if script.end != nil {
		script.end(conn)
	}
	_ = conn.SetReadDeadline(start.Add(3 * limit))
	all, err := io.ReadAll(conn)
	got := string(all)
	switch took := time.Since(start); {
	case isTimeoutError(err):
		got += "\nstays open"
	case err != nil:
		got += "\n" + err.Error()[strings.LastIndex(err.Error(), ":")+1:]
	case took < limit*3/4:
		got += "\nends before the limit"
	default:
		got += "\nends at the limit"
	}
	return got
}

func TestAcceptInLoopKeepsPlaces(t *testing.T) {
	addr, reached, _ := silentProxy(t)
	cfg := defaultTestConfig(addr, &stubTokenProvider{token: "tok"})
	cfg.MaxConns = 2
	proxy, _, _ := startServeForTest(t, cfg, 100*time.Millisecond)
	first, second := dialRawClient(t, proxy), dialRawClient(t, proxy)
	defer second.Close() //nolint:errcheck // end of the test
	time.Sleep(20 * time.Millisecond)
	third := dialRawClient(t, proxy)
	if _, err := io.WriteString(third, scriptConnect); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reached:
		t.Fatal("a third client was served")
	case <-time.After(50 * time.Millisecond):
	}
	_ = first.Close()
	select {
	case <-reached:
	case <-time.After(rawIOTimeout):
		t.Fatal("the place of a client that has gone is not free")
	}
}

func TestAcceptInLoopLeavesNoDescriptor(t *testing.T) {
	count := func() int {
		all, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Skip(err)
		}
		return len(all)
	}
	addr, _, _ := silentProxy(t)
	cfg := defaultTestConfig(addr, &stubTokenProvider{token: "tok"})
	proxy, _, _ := startServeForTest(t, cfg, 100*time.Millisecond)
	round := func() {
		for _, text := range []string{"", scriptConnect, scriptConnect[:9], "bad\r\n\r\n"} {
			conn := dialRawClient(t, proxy)
			_, _ = io.WriteString(conn, text)
			time.Sleep(time.Millisecond)
			resetConn(conn)
		}
	}
	round()
	time.Sleep(50 * time.Millisecond)
	before := count()
	for range 20 {
		round()
	}
	for end := time.Now().Add(rawIOTimeout); count() > before+4; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d open files, and %d before", count(), before)
		}
	}
}
