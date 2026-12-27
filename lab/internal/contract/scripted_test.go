package contract

import (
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
