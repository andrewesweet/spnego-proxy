package main

import (
	"bufio"
	"io"
	"maps"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

func init() {
	maps.Copy(faults, map[string]string{
		"pause-once": "HTTP-18: the pause before the end of a refused upload starts with the first part of the answer, and never again",
	})
}

func longContent(fields map[string][]string) (int, bool) {
	cl := fields["content-length"]
	if len(fields["transfer-encoding"]) > 0 || len(cl) != 1 {
		return 0, false
	}
	n, err := strconv.Atoi(cl[0])
	return n, err == nil && n > limitB
}

type answerPart struct {
	data []byte
	err  error
}

type upload struct {
	x     *exchange
	far   *peer
	parts chan answerPart
	quit  chan struct{}
	stop  chan struct{}
	sent  chan struct{}
	whole bool
	held  atomic.Bool

	rest  []byte
	err   error
	pause time.Duration
	from  time.Time
}

func (x *exchange) upload(method, line string, u uri, fields map[string][]string, length int) {
	s := x.s
	var far *peer
	var head string
	if s.noproxy == "*" {
		far = x.directDial(u)
		head = x.directHead(method, u, fields, length)
	} else if far = x.plainDial(1); far != nil {
		x.canReuse = false
		head = x.plainHead(method, line, u, fields, length, false)
	}
	if far == nil {
		return
	}
	defer far.close()
	up := &upload{x: x, far: far, parts: make(chan answerPart), quit: make(chan struct{}), stop: make(chan struct{}), sent: make(chan struct{})}
	defer close(up.quit)
	go up.receive()
	go up.send(head, length)

	br := bufio.NewReaderSize(up, 8<<10)
	answer, err := readHead(br)
	if err != nil {
		x.lost(far, err)
		return
	}
	first, got := split(answer)
	status, _ := strconv.Atoi(append(strings.Fields(first), "", "")[1])
	if status < 400 && s.answersFirst() {
		up.held.Store(true)
		x.answered = func() {
			up.held.Store(false)
			<-up.sent
		}
		x.pass(far, br, first, got, false)
		return
	}
	if status < 400 {
		<-up.sent
		if up.whole {
			x.pass(far, br, first, got, false)
		}
		return
	}
	close(up.stop)
	_ = far.raw.SetWriteDeadline(time.Now())
	<-up.sent
	if status == 407 && s.noproxy != "*" {
		s.auth.denied(x.had)
		x.refuse(502, "proxy_internal_error", "; received-status=407")
		return
	}
	if len(got["transfer-encoding"]) > 0 || len(got["content-length"]) == 1 {
		up.pause = 5 * time.Second
		if s.response > 0 {
			up.pause = min(up.pause, s.response/2)
		}
	}
	x.pass(far, br, first, got, false)
}

func (up *upload) send(head string, length int) {
	defer close(up.sent)
	x, c := up.x, up.x.client
	if _, err := io.WriteString(up.far.conn, head); err != nil {
		return
	}
	for length > 0 {
		for up.held.Load() {
			select {
			case <-up.quit:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
		x.mu.Lock()
		n := min(length, len(c.held))
		chunk := append([]byte(nil), c.held[:n]...)
		c.held = c.held[n:]
		over := n == 0 && (c.ended || c.gone || c.closed)
		x.cond.Broadcast()
		x.mu.Unlock()
		if over {
			up.far.close()
			return
		}
		select {
		case <-up.stop:
			return
		case <-up.quit:
			return
		default:
		}
		if n == 0 {
			time.Sleep(2 * time.Millisecond)
			continue
		}
		if _, err := up.far.conn.Write(chunk); err != nil {
			return
		}
		length -= n
	}
	up.whole = true
}

func (up *upload) receive() {
	for {
		buf := make([]byte, 16<<10)
		n, err := up.far.conn.Read(buf)
		select {
		case up.parts <- answerPart{buf[:n], err}:
		case <-up.quit:
			return
		}
		if err != nil {
			return
		}
	}
}

func (up *upload) Read(p []byte) (int, error) {
	for len(up.rest) == 0 {
		if up.err != nil {
			return 0, up.err
		}
		var limit, pause <-chan time.Time
		sent := up.sent
		select {
		case <-sent:
			sent = nil
			if r := up.x.s.response; r > 0 {
				limit = time.After(r)
			}
		default:
		}
		if up.pause > 0 {
			pause = time.After(time.Until(up.from.Add(up.pause)))
		}
	wait:
		for {
			select {
			case part := <-up.parts:
				up.rest, up.err = part.data, part.err
				if up.from.IsZero() || up.x.s.fault != "pause-once" {
					up.from = time.Now()
				}
				break wait
			case <-pause:
				up.pause, pause = 0, nil
				// If the stop cut a TLS record, no close_notify can follow it.
				_ = up.far.raw.CloseWrite()
			case <-sent:
				break wait
			case <-limit:
				return 0, os.ErrDeadlineExceeded
			}
		}
	}
	n := copy(p, up.rest)
	up.rest = up.rest[n:]
	return n, nil
}
