package upstream_test

import (
	"testing"
	"time"
)

func TestStreamBlockedWritesAreDetected(t *testing.T) {
	s := startServer(t)
	c, br := dial(t, s.Addr)
	sendReq(t, c, "GET http://any/stream/33554432?seed=7 HTTP/1.1\r\nHost: any\r\nProxy-Authorization: Negotiate tok-stream-block\r\n\r\n")
	code, h := readHead(t, br)
	if code != 200 || h["content-length"] != "33554432" {
		t.Fatalf("status=%d headers=%v", code, h)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := s.Stats()
		if st.BlockedWrites > 0 && st.BlockedBodies > 0 {
			if st.BytesOut <= 0 {
				t.Fatalf("blocked write without bytes out: %+v", st)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slow reader was not observed as blocked: %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStreamRejectsBadLength(t *testing.T) {
	s := startServer(t)
	c, br := dial(t, s.Addr)
	sendReq(t, c, "GET http://any/stream/notanumber HTTP/1.1\r\nHost: any\r\nProxy-Authorization: Negotiate tok-bad-len\r\n\r\n")
	code, _ := readHead(t, br)
	if code != 400 {
		t.Fatalf("status = %d, want 400", code)
	}
	if st := s.Stats(); st.BytesOut != 0 {
		t.Fatalf("unexpected stream state: %+v", st)
	}
}
