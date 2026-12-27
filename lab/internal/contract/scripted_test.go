package contract

import (
	"io"
	"net"
	"testing"
	"time"
)

// A connection can still be on its way to Accept when the client is done.
func TestFinishWaitsForExpectedConnections(t *testing.T) {
	s, err := StartScripted("target", []ConnScript{{}}, Vars{})
	if err != nil {
		t.Fatal(err)
	}
	dialled := make(chan error, 1)
	go func() {
		time.Sleep(50 * time.Millisecond)
		c, err := net.DialTimeout("tcp", s.Addr(), 2*time.Second)
		if err == nil {
			_ = c.Close()
		}
		dialled <- err
	}()
	errs := s.Finish(3 * time.Second)
	if err := <-dialled; err != nil {
		t.Fatalf("the listener closed too early: %v", err)
	}
	if len(errs) > 0 {
		t.Fatalf("want no errors, got %q", errs)
	}
}

func TestScriptedConnectTarget(t *testing.T) {
	for _, tc := range []struct {
		method, want, got string
		match             bool
	}{
		{"CONNECT", "example.com:443", "EXAMPLE.COM:0443", true},
		{"CONNECT", "example.com:443", "example.com:8443", false},
		{"CONNECT", "example.com:443", "other.example:443", false},
		{"GET", "http://example.com/a", "http://example.com/A", false},
	} {
		m := &Message{Method: tc.method, Target: tc.got}
		exp := &RequestExpect{Method: tc.method, Target: tc.want}
		if err := checkRequest(m, exp, Vars{}); (err == nil) != tc.match {
			t.Errorf("%s %s against %s: got %v, want match %v", tc.method, tc.got, tc.want, err, tc.match)
		}
	}
}

// The proxy can close with the 407 body unread. Its reset may arrive
// before the script ends its writing side.
func TestChallengeResetBeforeHalfClose(t *testing.T) {
	const head = "HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\nContent-Length: 6\r\n\r\n"
	s, err := StartScripted("upstream", []ConnScript{{Steps: []UpstreamStep{
		{Op: "send", Text: head + "denied"},
		{Op: "wait", WaitMS: 50},
		{Op: "half_close"},
		{Op: "expect_closed"},
	}}}, Vars{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := net.DialTimeout("tcp", s.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, len(head))); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).SetLinger(0)
	_ = c.Close()
	if errs := s.Finish(time.Second); len(errs) > 0 {
		t.Fatalf("valid reset: %v", errs)
	}
}
