package proxy

import (
	"bytes"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// blockedWriter is a log that nobody reads until open is closed.
type blockedWriter struct {
	open    chan struct{}
	entered chan struct{}
	once    sync.Once
	mu      sync.Mutex
	got     bytes.Buffer
}

func (w *blockedWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.open
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.got.Write(p)
}

// TestClosingLogHoldsNothingUp has a log that takes no line. The other tunnels
// of the loop go on, and a place of -max-conns is free. But the tunnel counts as
// open for a shutdown until its line is out.
func TestClosingLogHoldsNothingUp(t *testing.T) {
	out := &blockedWriter{open: make(chan struct{}), entered: make(chan struct{})}
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(out, nil)))
	defer slog.SetDefault(before)

	client, conn := newTunnelTestTCPPair(t)
	peer, server := newTunnelTestTCPPair(t)
	tunnel := newTunnel(conn, peer, nil, nil, time.Minute)
	tunnel.target = "a.example:443"
	place := newSessionSlots(1)
	place <- struct{}{}
	tunnel.place = place
	logged := make(chan struct{})
	if !tunnel.joinLoop(func() { close(logged) }) {
		t.Fatal("no event loop took the tunnel")
	}
	_, _ = client.Close(), server.Close()
	select {
	case <-out.entered:
	case <-time.After(rawIOTimeout):
		t.Fatal("no line for the tunnel")
	}
	if len(place) != 0 {
		t.Error("the tunnel holds its place while its line waits")
	}
	clients, servers, _ := openLoopTunnels(t, 1, time.Minute, nil)
	echoOnce(t, clients[0], servers[0], "still served")
	select {
	case <-logged:
		t.Error("the tunnel is done without its line")
	default:
	}
	close(out.open)
	select {
	case <-logged:
	case <-time.After(rawIOTimeout):
		t.Fatal("the tunnel is not done")
	}
	out.mu.Lock()
	defer out.mu.Unlock()
	if !bytes.Contains(out.got.Bytes(), []byte(`"msg":"tunnel closed"`)) || !bytes.Contains(out.got.Bytes(), []byte(`"target":"a.example:443"`)) {
		t.Errorf("got the line %q", out.got.String())
	}
}

// TestClosingLogIsBounded demands that lines without end cannot pile up when
// -max-conns limits the tunnels.
func TestClosingLogIsBounded(t *testing.T) {
	const ended = closingLogAhead + 10
	log := &closingLog{wake: make(chan struct{}, 1)} // nobody writes
	places := newSessionSlots(ended)
	for range ended {
		places <- struct{}{}
		log.add(&tunnel{place: places})
	}
	if len(places) != ended-closingLogAhead {
		t.Errorf("%d places are in use with %d lines waiting, want %d", len(places), ended, ended-closingLogAhead)
	}
}
