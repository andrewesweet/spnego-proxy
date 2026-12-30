package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func largeAnswers(t *testing.T, before func()) string {
	t.Helper()
	return startRawTCPServer(t, func(conn net.Conn) {
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		before()
		head, body := largeReply(req.URL.Path == "/chunked", largeBody)
		_, _ = io.WriteString(conn, head+body)
	}).Addr()
}

func askAndReadNothing(t *testing.T, addr, path string) net.Conn {
	t.Helper()
	client := dialRawClient(t, addr)
	if err := client.(*net.TCPConn).SetReadBuffer(64 << 10); err != nil {
		t.Fatal(err)
	}
	_ = client.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = fmt.Fprintf(client, "GET http://a.example/%s HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", path)
	return client
}

func wholeAnswer(client net.Conn) error {
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close() //nolint:errcheck // the read tells
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		return fmt.Errorf("%s breaks off after %d bytes: %w", resp.Status, n, err)
	}
	if n != largeBody || resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s with %d bytes", resp.Status, n)
	}
	return nil
}

func TestStalledClientGivesItsPlaceAway(t *testing.T) {
	for _, path := range []string{"plain", "chunked"} {
		for _, others := range []int{0, 3} {
			t.Run(fmt.Sprintf("%s, %d other clients", path, others), func(t *testing.T) {
				t.Parallel()
				cfg := defaultTestConfig(largeAnswers(t, func() {}), &stubTokenProvider{token: "tok"})
				cfg.MaxConns = 1 + others
				cfg.ReadTimeout = 20 * time.Second
				addr, _, _ := startServeForTest(t, cfg, rawIOTimeout)
				askAndReadNothing(t, addr, path)
				time.Sleep(300 * time.Millisecond)
				for range others {
					_, _ = io.WriteString(dialRawClient(t, addr), "GET ")
				}
				time.Sleep(lingerTimeout - 1300*time.Millisecond)
				if err := wholeAnswer(askAndReadNothing(t, addr, path)); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

func TestStoppingProxyHandsOverWhatTheSocketsTake(t *testing.T) {
	for _, path := range []string{"plain", "chunked"} {
		for _, way := range []struct {
			name  string
			drain time.Duration
			late  bool
		}{
			{"short drain", 200 * time.Millisecond, false},
			{"long drain", 2 * time.Second, false},
			{"answer after the signal", time.Second, true},
		} {
			t.Run(path+", "+way.name, func(t *testing.T) {
				t.Parallel()
				asked, stopped := make(chan struct{}), make(chan struct{})
				cfg := defaultTestConfig(largeAnswers(t, func() {
					close(asked)
					if way.late {
						<-stopped
						time.Sleep(100 * time.Millisecond)
					}
				}), &stubTokenProvider{token: "tok"})
				addr, shutdown, served := startServeForTest(t, cfg, way.drain)
				client := askAndReadNothing(t, addr, path)
				<-asked
				if !way.late {
					time.Sleep(time.Second)
				}
				shutdown()
				close(stopped)
				waitServe(t, served, way.drain+rawIOTimeout)
				if err := wholeAnswer(client); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

func TestBoundNeedsHalfOfThePlacesFree(t *testing.T) {
	places := newSessionSlots(4)
	for taken := 1; taken <= 4; taken++ {
		places.acquireNow()
		_, conn := tcpPair(t)
		_, far := tcpPair(t)
		defer conn.Close() //nolint:errcheck // nothing was sent
		defer far.Close()  //nolint:errcheck // nothing was sent
		server := newResponseConn(far, 0)
		server.session = &ClientSession{ctx: t.Context(), cfg: Config{places: places}}
		r := newSendRoom(conn, server)
		defer r.end()
		held, _ := bufferHeld(t, far)
		r.limit(true)
		room, _ := unsentRoom(t, conn)
		if few := taken < 2; held != few || (room == leastSendRoom) != few {
			t.Errorf("with %d of 4 places taken the hold is %v and the limit %d", taken, held, room)
		}
	}
}
