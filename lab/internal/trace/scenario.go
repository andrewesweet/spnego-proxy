// Package trace drives a proxy as a black box. It plays the client, the
// upstream proxy and the target, writes down what happens at their sockets,
// and decides whether that record fits the rules in lab/spec/rules.
//
// A generator makes the scenarios from the environment events of the models
// and from a seed. Two checks judge a record: TLC looks for a behaviour of the
// model that explains it (order and safety), and Go compares its times with the
// limits (what must happen in the end).
package trace

import (
	"fmt"
	"time"
)

// Limits that the lab gives to the proxy by flag. F has no flag. Each is well
// above Soft, so that a clock which is really too short is seen.
const (
	LimitR = 2500 * time.Millisecond // -response-timeout
	LimitT = 3 * time.Second         // -idle-timeout
	LimitC = 2 * time.Second         // -dial-timeout
	LimitD = 3 * time.Second         // -drain-timeout
	LimitS = 4 * time.Second         // -tunnel-setup-timeout, where a scenario wants it
)

// Tolerances. What must happen at once is fine up to Soft, the 1 s of the
// rules, and a fault after Hard. Between them a run is undecided. A limit may
// end up to Soft too early.
const (
	Soft = time.Second
	Hard = 1200 * time.Millisecond
)

// Scenario is everything that the environment does in one exchange.
type Scenario struct {
	Seed  uint64 `json:"seed"`
	Index int    `json:"index"`

	Mode string `json:"mode"` // direct, upstream, or breaker
	Link string `json:"link"` // plain, tls12, tls13
	Off  bool   `json:"off"`  // R and T are off (0)
	Far  string `json:"far"`  // accept, refuse, ignore, nxdomain; with TLS also badcert, nottls, alert, hang

	Request  string `json:"request"`             // class of the CONNECT, as in Tunnel.tla
	Early    int    `json:"early,omitempty"`     // payload in the same write as the CONNECT
	UpText   string `json:"up_text,omitempty"`   // the client's payload starts with this
	Split    bool   `json:"split,omitempty"`     // the CONNECT arrives in two pieces
	EndEarly bool   `json:"end_early,omitempty"` // the client's FIN follows at once

	Setup bool          `json:"setup,omitempty"` // S is on
	Now   bool          `json:"now,omitempty"`   // D is 0
	Minus bool          `json:"minus,omitempty"` // only to diagnose obsolete replays (HTTP-10)
	Full  bool          `json:"full,omitempty"`  // no place comes free during W
	Crowd int           `json:"crowd,omitempty"` // K, and so many clients before this one
	Hold  time.Duration `json:"hold,omitempty"`  // the client is connected for so long before it sends its CONNECT

	Steps []Step `json:"steps"`
	// Of the area breaker, whose mode is "breaker".
	Threshold int    `json:"threshold,omitempty"` // N
	First     string `json:"first,omitempty"`     // what the password file holds at the start
	Tries     int    `json:"tries,omitempty"`     // M, 0 is off
	Life      int    `json:"life,omitempty"`      // lifetime of the tickets in seconds, 0 is a day

	Limits bool `json:"limits,omitempty"` // wait for the clocks at the end
	Block  bool `json:"block,omitempty"`  // a side stops reading
}

// Step is one act of the environment. It is done when Wait holds and Gap has
// passed after the step before it.
type Step struct {
	Who  string        `json:"who"` // client, far, proxy, file, kdc, upstream
	Op   string        `json:"op"`  // send, fin, rst, pause, resume, reply, rest, body, bodyend, signal, arrive, leave, write, deny, or a kind of KDC message
	N    int           `json:"n,omitempty"`
	Arg  string        `json:"arg,omitempty"` // class of the reply
	Fin  bool          `json:"fin,omitempty"` // the end follows in the same moment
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

// drain is D.
func (s *Scenario) drain() time.Duration {
	if s.Now {
		return 0
	}
	return LimitD
}

// Solo says that the scenario needs a proxy process of its own.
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

// Event is one line of the record. T is on one monotonic clock: for an input,
// the time just before the lab acts, and for an output the time just after the
// lab has read it. So a cause never comes after its effect.
type Event struct {
	T    time.Duration `json:"t"`
	Conn string        `json:"conn"`           // c, f1, f2: the client's connection, the far ones
	Kind string        `json:"kind"`           // see the constants
	Dir  string        `json:"dir,omitempty"`  // up, down
	Off  int64         `json:"off,omitempty"`  // payload bytes of this stream so far
	Num  int64         `json:"num,omitempty"`  // status, number of the CONNECT, passed bytes of a probe
	Text string        `json:"text,omitempty"` // raw header section, class, digest
	ID   string        `json:"id,omitempty"`   // of a message to the KDC, the same if it is sent again
	T0   time.Duration `json:"t0,omitempty"`   // of several merged writes the last time, of reads the first

	// Of the area breaker.
	Ticket string        `json:"ticket,omitempty"` // digest of the ticket that a message holds or grants
	End    time.Duration `json:"end,omitempty"`    // when the granted ticket ends
	Due    time.Duration `json:"due,omitempty"`    // when 5/6 of its lifetime have passed
	Renew  bool          `json:"renew,omitempty"`  // it can be renewed
}

// Kinds of events. The first group is input.
const (
	EvConnect = "connect" // the client sends its CONNECT, Text is the class
	EvSend    = "send"    // payload up to Off is handed to the kernel
	EvFin     = "fin"     // end of sending
	EvRst     = "rst"     // reset, or a TLS link that ends without close_notify
	EvReply   = "reply"   // the upstream sends a header section, Text is the class
	EvRest    = "rest"    // the rest of a 407
	EvBody    = "body"    // content of a refusal up to Off
	EvBodyEnd = "bodyend" // the refusal is complete
	EvPause   = "pause"
	EvResume  = "resume"
	EvSignal  = "signal"

	EvConn    = "conn"    // the proxy has connected to the far side
	EvAsk     = "ask"     // the upstream reads CONNECT number Num, Text is its raw head
	EvInterim = "interim" // the client reads a 1xx
	EvHead    = "head"    // the client reads the final header section
	EvRefBody = "refbody" // the client has read content of a refusal up to Off
	EvWhole   = "whole"   // the refusal is complete for the client, Text is the framing
	EvArr     = "arr"     // payload up to Off arrived
	EvBad     = "bad"     // a byte that nobody sent there
	EvEnd     = "end"     // the receiver reads the end of sending
	EvReset   = "reset"   // the receiver reads a reset
	EvGone    = "gone"    // the proxy's socket for this connection has no owner any more
	EvProbe   = "probe"   // the proxy has received Off bytes of a stream and passed on Num
	EvTCP     = "tcp"     // at a reset: the lab's TCP had received Off bytes of the Num that the proxy had written
	EvLook    = "look"    // the lab reads again what a paused side has got, after the proxy closed it
	EvLog     = "log"     // the line `tunnel closed`, Text is the reason, Off and Num the bytes up and down
	EvTook    = "took"    // the proxy's TCP has every byte up to Off: Text is "arrived", or "read" if the proxy has read them
	EvOver    = "over"    // the process ended in order after the exchange, and all its lines were read
	EvFull    = "full"    // the CONNECT was sent while K other clients are served
	EvFree    = "free"    // the proxy has closed the tunnel that held the place, as its far side shows
	EvExit    = "exit"    // the process has ended
	EvNote    = "note"    // something went wrong in the lab
	EvDone    = "done"    // the lab stopped watching
)
