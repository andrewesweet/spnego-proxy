package proxy

import (
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoopSendsNothingAfterThePartOfARequest(t *testing.T) {
	received := make(chan string, 1)
	upstream := startRawTCPServer(t, func(conn net.Conn) {
		all, _ := io.ReadAll(conn)
		received <- string(all)
	})
	cfg := defaultTestConfig(upstream.Addr(), &stubTokenProvider{token: "tok"})
	cfg.TunnelSetupTimeout = 60 * time.Millisecond
	h := holdLoop(t, cfg)
	h.send(t, scriptConnect)
	h.turn(0)
	u := h.t.loop.setup
	u.sent, u.toSend, u.stepEnds = false, []byte("the rest"), u.setupEnds
	time.Sleep(time.Until(u.setupEnds))
	h.expire(time.Now())
	if status, _ := h.response(t); status != http.StatusGatewayTimeout {
		t.Errorf("answer %d", status)
	}
	select {
	case all := <-received:
		if n := strings.Count(all, "CONNECT "); n != 1 {
			t.Errorf("the head went out %d times", n)
		}
	case <-time.After(rawIOTimeout):
		t.Error("the connection to the upstream proxy stays open")
	}
}

func TestLoopDoesNotReadARequestAgainAfterADial(t *testing.T) {
	h := holdLoop(t, defaultTestConfig("255.255.255.255:9", &stubTokenProvider{token: "tok"}))
	h.send(t, scriptConnect)
	u := h.t.loop.setup
	h.turn(0)
	if u.dialErr == nil {
		t.Fatal("the dial did not fail at once")
	}
	if len(u.fromClient) > 0 {
		t.Error("the request is served again from its start")
	}
	if status, _ := h.response(t); status != http.StatusBadGateway {
		t.Errorf("answer %d", status)
	}
}

func TestLoopCopiesWithoutAPipe(t *testing.T) {
	l := newHeldLoop(t)
	client, server, tun := l.holdTunnel(t, time.Minute)
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close() //nolint:errcheck // nothing was written
	for spare := true; spare; {
		select {
		case p := <-sparePipes:
			p.close()
		default:
			spare = false
		}
	}
	sparePipes <- splicePipe{r: int(null.Fd()), w: int(null.Fd())} // a splice into it fails
	defer func() { <-sparePipes }()
	tun.halves[0].bulk = true
	const text = "copied"
	if _, err := io.WriteString(client, text); err != nil {
		t.Fatal(err)
	}
	waitUnread(t, tun.halves[0].src.(*loopSocket), len(text))
	l.turn(0)
	got := make([]byte, len(text))
	_ = server.SetReadDeadline(time.Now().Add(rawIOTimeout))
	if _, err := io.ReadFull(server, got); err != nil || string(got) != text {
		t.Errorf("got %q, %v, and the tunnel ended with %q", got, err, tun.reason)
	}
}
