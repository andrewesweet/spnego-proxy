package trace

import (
	"encoding/binary"
	"fmt"
	"sync"
	"time"
)

type Record struct {
	Scenario *Scenario     `json:"scenario"`
	Exchange uint32        `json:"exchange"`
	Events   []Event       `json:"events"`
	Stall    time.Duration `json:"stall,omitempty"`
	Void     string        `json:"void,omitempty"`
	Tries    int           `json:"tries,omitempty"`

	mu    sync.Mutex
	over  bool
	start time.Time
	wake  chan struct{}
}

func newRecord(s *Scenario, ex uint32) *Record {
	return &Record{Scenario: s, Exchange: ex, start: time.Now(), wake: make(chan struct{}, 1)}
}

func (r *Record) now() time.Duration { return time.Since(r.start) }

func (r *Record) at(wall time.Time) time.Duration { return r.now() + time.Until(wall) }

func (r *Record) add(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.over && e.Kind != EvLog && e.Kind != EvBad && e.Kind != EvOver {
		return
	}
	r.over = r.over || e.Kind == EvDone
	e.T = r.now()
	if n := len(r.Events); n > 0 {
		last := &r.Events[n-1]
		if last.Kind == e.Kind && last.Conn == e.Conn && last.Dir == e.Dir {
			if last.T0 == 0 {
				last.T0 = last.T
			}
			near := e.T-min(last.T, last.T0) < 20*time.Millisecond
			switch e.Kind {
			case EvSend:
				if near {
					last.Off, last.T0 = e.Off, e.T
					return
				}
			case EvArr, EvRefBody:
				if near {
					last.Off, last.T = e.Off, e.T
					return
				}
			case EvProbe:
				if last.Off == e.Off && last.Num == e.Num {
					return
				}
			}
		}
	}
	r.Events = append(r.Events, e)
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *Record) began() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.Events {
		if e.Kind == EvConnect || e.Kind == EvFull {
			return r.start.Add(e.T)
		}
	}
	return r.start
}

func (r *Record) snapshot() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.Events...)
}

func (r *Record) owed(dir string) (off int64, since time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.Events) - 1; i >= 0; i-- {
		switch e := r.Events[i]; {
		case e.Dir != dir:
		case e.Kind == EvArr && off == 0, e.Kind == EvArr && e.Off >= off:
			return 0, since
		case e.Kind == EvArr:
			return off, since
		case e.Kind == EvSend && off == 0:
			off, since = e.Off, r.start.Add(max(e.T, e.T0))
		}
	}
	return off, since
}

func (r *Record) has(kind, conn string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.Events {
		if e.Kind == kind && (conn == "" || e.Conn == conn) {
			return true
		}
	}
	return false
}

func (r *Record) between(kind string, from, to time.Duration) int {
	n := 0
	for _, e := range r.Events {
		if e.Kind == kind && e.T > from && e.T <= to {
			n++
		}
	}
	return n
}

func (r *Record) unreachable(from, to time.Duration) bool {
	down := false
	for _, e := range r.Events {
		if e.T > to {
			break
		}
		if e.Kind == EvNet {
			if down && e.T >= from {
				return true
			}
			down = e.Text == "down"
		}
	}
	return down
}

func (r *Record) count(kind string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.Events {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func (e Event) String() string {
	out := fmt.Sprintf("%10.3f ms  %-2s %-8s", float64(e.T.Microseconds())/1000, e.Conn, e.Kind)
	if e.Dir != "" {
		out += " " + e.Dir
	}
	if e.Kind == EvProbe {
		return out + fmt.Sprintf(" received %d, passed on %d", e.Off, e.Num)
	}
	switch e.Kind {
	case EvTCP:
		return out + fmt.Sprintf(" of %d bytes that the proxy's TCP took, %d arrived %s", e.Num, e.Off, e.Text)
	case EvLog:
		return out + fmt.Sprintf(" %q, %d bytes up, %d bytes down", e.Text, e.Off, e.Num)
	}
	if e.Num != 0 {
		out += fmt.Sprintf(" %d", e.Num)
	}
	if e.Off != 0 {
		out += fmt.Sprintf(" up to byte %d", e.Off)
	}
	if e.Text != "" {
		text := e.Text
		if len(text) > 160 {
			text = text[:160] + "..."
		}
		out += fmt.Sprintf(" %q", text)
	}
	if e.Ticket != "" {
		out += " ticket " + e.Ticket
	}
	if e.End != 0 {
		out += fmt.Sprintf(", ends at %d ms", e.End.Milliseconds())
	}
	if e.Due != 0 {
		out += fmt.Sprintf(", due at %d ms", e.Due.Milliseconds())
	}
	return out
}

const (
	streamUp   = 1
	streamDown = 2
	streamBody = 3
)

func block(ex uint32, stream byte, i int64) uint64 {
	z := uint64(ex)<<40 ^ uint64(stream)<<36 ^ uint64(i)
	z += 0x9e3779b97f4a7c15
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

type stream struct {
	ex   uint32
	id   byte
	text string
}

func (s stream) fill(off int64, buf []byte) {
	n := 0
	if off < int64(len(s.text)) {
		n = copy(buf, s.text[off:])
	}
	var word [8]byte
	for n < len(buf) {
		pos := off + int64(n)
		binary.LittleEndian.PutUint64(word[:], block(s.ex, s.id, pos/8))
		n += copy(buf[n:], word[pos%8:])
	}
}

func (s stream) check(off int64, buf []byte) int {
	want := make([]byte, len(buf))
	s.fill(off, want)
	for i := range buf {
		if buf[i] != want[i] {
			return i
		}
	}
	return -1
}
