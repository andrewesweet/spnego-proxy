package load

import (
	"net"
	"testing"
	"time"
)

func TestS7LookTellsUnreadFromUnanswered(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	stats := make([]s7WorkerStat, 4) // idle, unsent, unanswered and unread
	stats[1].place.state.Store(s7Unsent)
	for i := 2; i < 4; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		server, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		if i == 3 {
			if _, err := server.Write([]byte("answer")); err != nil {
				t.Fatal(err)
			}
		}
		stats[i].place.conn.Store(c.(*net.TCPConn))
		stats[i].place.state.Store(s7Sent)
	}
	q := newS7Queue(4, 1)
	q.offer(slot{at: time.Now()})
	want := S7Where{Waiting: 1, Idle: 1, Unsent: 1, Unanswered: 1, Unread: 1}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		got := s7Look(q, stats)
		if got == want {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("saw %+v, want %+v", got, want)
		}
	}
	_ = stats[3].place.conn.Load().Close()
	if n := unreadOctets(stats[3].place.conn.Load()); n != 0 {
		t.Errorf("a closed connection holds %d octets", n)
	}
}
