package trace

import (
	"fmt"
	"time"
)

const (
	LimitR = 2500 * time.Millisecond
	LimitT = 3 * time.Second
	LimitC = 2 * time.Second
	LimitD = 3 * time.Second
	LimitS = 4 * time.Second
)

const (
	Soft = time.Second
	Hard = 1200 * time.Millisecond
)

type Scenario struct {
	Seed  uint64 `json:"seed"`
	Index int    `json:"index"`

	Mode string `json:"mode"`
	Link string `json:"link"`
	Off  bool   `json:"off"`
	Far  string `json:"far"`

	Request  string `json:"request"`
	Early    int    `json:"early,omitempty"`
	UpText   string `json:"up_text,omitempty"`
	Split    bool   `json:"split,omitempty"`
	EndEarly bool   `json:"end_early,omitempty"`

	Setup bool          `json:"setup,omitempty"`
	Now   bool          `json:"now,omitempty"`
	Minus bool          `json:"minus,omitempty"`
	Full  bool          `json:"full,omitempty"`
	Crowd int           `json:"crowd,omitempty"`
	Hold  time.Duration `json:"hold,omitempty"`

	Steps     []Step `json:"steps"`
	Threshold int    `json:"threshold,omitempty"`
	First     string `json:"first,omitempty"`
	Tries     int    `json:"tries,omitempty"`
	Life      int    `json:"life,omitempty"`

	Limits bool `json:"limits,omitempty"`
	Block  bool `json:"block,omitempty"`
}

type Step struct {
	Who  string        `json:"who"`
	Op   string        `json:"op"`
	N    int           `json:"n,omitempty"`
	Arg  string        `json:"arg,omitempty"`
	Fin  bool          `json:"fin,omitempty"`
	Wait string        `json:"wait,omitempty"`
	Gap  time.Duration `json:"gap,omitempty"`
}

func (s Step) String() string {
	out := s.Who + " " + s.Op
	if s.Arg != "" {
		out += " " + s.Arg
	}
	if s.N != 0 {
		out += fmt.Sprintf(" %d", s.N)
	}
	if s.Fin {
		out += "+fin"
	}
	if s.Wait != "" {
		out += " when " + s.Wait
	}
	if s.Gap != 0 {
		out += " after " + s.Gap.String()
	}
	return out
}

func (s *Scenario) drain() time.Duration {
	if s.Now {
		return 0
	}
	return LimitD
}

func (s *Scenario) Solo() bool {
	for _, st := range s.Steps {
		if st.Op == "signal" {
			return true
		}
	}
	return false
}

func (s *Scenario) clone() *Scenario {
	c := *s
	c.Steps = append([]Step(nil), s.Steps...)
	return &c
}

type Event struct {
	T    time.Duration `json:"t"`
	Conn string        `json:"conn"`
	Kind string        `json:"kind"`
	Dir  string        `json:"dir,omitempty"`
	Off  int64         `json:"off,omitempty"`
	Num  int64         `json:"num,omitempty"`
	Text string        `json:"text,omitempty"`
	ID   string        `json:"id,omitempty"`
	T0   time.Duration `json:"t0,omitempty"`

	Ticket string        `json:"ticket,omitempty"`
	End    time.Duration `json:"end,omitempty"`
	Due    time.Duration `json:"due,omitempty"`
	Renew  bool          `json:"renew,omitempty"`
}

const (
	EvConnect = "connect"
	EvSend    = "send"
	EvFin     = "fin"
	EvRst     = "rst" // a TLS link that ends without close_notify is a reset
	EvReply   = "reply"
	EvRest    = "rest"
	EvBody    = "body"
	EvBodyEnd = "bodyend"
	EvPause   = "pause"
	EvResume  = "resume"
	EvSignal  = "signal"

	EvConn    = "conn"
	EvAsk     = "ask"
	EvInterim = "interim"
	EvHead    = "head"
	EvRefBody = "refbody"
	EvWhole   = "whole"
	EvArr     = "arr"
	EvBad     = "bad"
	EvEnd     = "end"
	EvReset   = "reset"
	EvGone    = "gone"
	EvProbe   = "probe"
	EvTCP     = "tcp"
	EvLook    = "look"
	EvLog     = "log"
	EvTook    = "took"
	EvOver    = "over"
	EvFull    = "full"
	EvFree    = "free"
	EvExit    = "exit"
	EvNote    = "note"
	EvDone    = "done"
)
