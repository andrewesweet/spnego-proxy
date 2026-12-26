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
