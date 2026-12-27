package trace

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// rig is one running proxy with the far side that it was started for.
type rig struct {
	proxy    *env.Proxy
	key      string
	upstream net.Listener // nil in direct mode
	tlsConf  *tls.Config  // of the upstream proxy, nil on a plain link
	dead     string       // direct mode: an address where nobody answers
	closed   string       // direct mode: an address that refuses

	mu    sync.Mutex
	next  uint32
	live  map[uint32]*exchange
	over  map[uint32]time.Time // when the exchanges were over
	stray []string             // connections that never carried a CONNECT of a known exchange

	own          *Rig
	upstreamAddr string
	freed        chan struct{}          // a filling tunnel was reset
	clients      map[string][]*exchange // by the address that the proxy sees
	logMu        sync.Mutex
	logged       int    // bytes of the output that were read
	rest         []byte // an unfinished line
}

// exchange is one running scenario.
type exchange struct {
	rig    *rig
	sc     *Scenario
	id     uint32
	rec    *Record
	target string
	up     stream
	down   stream
	body   stream

	client  *link
	upOff   int64 // payload that the lab has handed to the client's writer
	downOff int64
	bodyOff int64
	cHead   []byte
	final   *head // these three belong to the goroutine that reads the client's link
	cBody   *body
	downGot int64
	status  atomic.Int64 // of the final header section

	mu    sync.Mutex
	far   []*farSide
	last  map[string]Event // the last probe of each stream
	taken map[string]Event // the last EvTook
	ln    net.Listener     // direct mode

	crowd []*net.TCPConn // the clients that take all places
}

// farSide is one connection of an exchange to its far side.
type farSide struct {
	x     *exchange
	link  *link
	name  string // f1, f2
	asks  int
	upGot int64
	raw   atomic.Int64 // bytes before the payload of the client
	sent  atomic.Int64 // bytes that the lab sent and that are not payload
	size  int64        // announced content of the refusal

	chunked bool // the refusal comes in chunks

	mu    sync.Mutex
	reply string // class of the last whole answer
	over  bool   // that answer is complete, so the next bytes are a new request
}

func (r *rig) serve() {
	for {
		c, err := r.upstream.Accept()
		if err != nil {
			return
		}
		go r.handle(c.(*net.TCPConn))
	}
}

// neverTLS is an upstream proxy that takes TCP connections and then says nothing
// or something that is not TLS.
func (r *rig) neverTLS(mode string) {
	for {
		c, err := r.upstream.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			if mode == "alert" {
				_, _ = c.Write([]byte{21, 3, 3, 0, 2, 2, 40})
			} else if mode == "nottls" {
				_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
			}
			_, _ = io.Copy(io.Discard, c)
		}()
	}
}

// handle reads the CONNECTs of one connection from the proxy. A connection
// belongs to an exchange from the moment when its CONNECT names it.
func (r *rig) handle(raw *net.TCPConn) {
	var conn net.Conn = raw
	if r.tlsConf != nil {
		tc := tls.Server(&eofConn{Conn: raw}, r.tlsConf)
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			return
		}
		_ = raw.SetDeadline(time.Time{})
		conn = tc
	}
	l := newLink(raw, conn)
	var cur *farSide
	var buf []byte
	filler := false
	kind, detail := l.readLoop(func(data []byte) {
		if cur != nil {
			if reply, over := cur.state(); !over || reply != "challenge" && reply != "refusal" {
				cur.payload(data)
				return
			}
		}
		buf = append(buf, data...)
		for {
			end := bytes.Index(buf, []byte("\r\n\r\n"))
			if end < 0 {
				if cur != nil && !bytes.HasPrefix(buf, []byte("CONNECT ")[:min(8, len(buf))]) {
					cur.payload(buf)
					buf = nil
				}
				return
			}
			raw, rest := string(buf[:end+4]), buf[end+4:]
			buf = nil
			x, asked := r.owner(raw), strings.ToLower(raw)
			switch {
			case x == nil && strings.Contains(asked, "warm.test"):
				_ = l.write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				l.endWrite()
				return
			case x == nil && strings.Contains(asked, ".fill.test"):
				filler = true
				switch {
				case strings.Contains(asked, "open.fill"):
					_ = l.write([]byte(replies["200"]))
				case strings.Contains(asked, "refuse.fill"):
					_ = l.write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
				}
				return
			case x == nil && r.late(raw):
				// The client left while this CONNECT was on its way.
				_ = l.raw.Close()
				return
			case x == nil:
				r.mu.Lock()
				r.stray = append(r.stray, fmt.Sprintf("a request that no client made: %q", strings.SplitN(raw, "\r\n", 2)[0]))
				r.mu.Unlock()
				return
			case cur == nil || cur.x != x:
				cur = x.addFar(l)
			}
			cur.ask(raw)
			if len(rest) > 0 {
				cur.payload(rest)
			}
			return
		}
	})
	if cur != nil && kind != "" {
		cur.x.ended(cur.link, cur.name, kind, "up", cur.upGot, detail)
	}
	if filler && kind == EvEnd {
		return // it stays half-closed as long as the client's place is taken
	}
	if filler {
		select {
		case r.freed <- struct{}{}:
		default:
		}
	}
	if cur == nil || kind == "" {
		l.close()
	}
}

func (r *rig) owner(raw string) *exchange {
	id, ok := exchangeID(raw)
	if !ok {
		return nil // whose target it is not says ask
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.live[id]
}

// late reports whether a request belongs to an exchange that was over only a
// moment ago.
func (r *rig) late(raw string) bool {
	id, ok := exchangeID(raw)
	r.mu.Lock()
	defer r.mu.Unlock()
	over, known := r.over[id]
	return ok && known && time.Since(over) < Hard
}

func exchangeID(raw string) (uint32, bool) {
	line, _, _ := strings.Cut(raw, "\r\n")
	line = strings.ToLower(line)
	i := strings.Index(line, "x")
	if i < 0 {
		return 0, false
	}
	digits := line[i+1:]
	if j := strings.IndexByte(digits, '.'); j >= 0 {
		digits = digits[:j]
	}
	n, err := strconv.ParseUint(digits, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

// authority splits a request target. The case of the host and the spelling of
// the port are the proxy's to choose.
func authority(target string) (host string, port uint64, ok bool) {
	i := strings.LastIndexByte(target, ':')
	if i < 0 {
		return "", 0, false
	}
	port, err := strconv.ParseUint(target[i+1:], 10, 64)
	return strings.ToLower(target[:i]), port, err == nil
}

func sameTarget(a, b string) bool {
	h1, p1, ok1 := authority(a)
	h2, p2, ok2 := authority(b)
	return ok1 && ok2 && h1 == h2 && p1 == p2
}

func (x *exchange) addFar(l *link) *farSide {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.sc.Block {
		// The read buffer stays as it is. Made smaller after the handshake, the
		// kernel would not announce the room that a reader makes.
		_ = l.raw.SetWriteBuffer(64 << 10)
	}
	f := &farSide{x: x, link: l, name: fmt.Sprintf("f%d", len(x.far)+1)}
	f.raw.Store(l.read.Load())
	f.sent.Store(l.accepted.Load())
	x.far = append(x.far, f)
	x.rec.add(Event{Conn: f.name, Kind: EvConn})
	if len(x.far) == 1 && l.born.Before(x.rec.began()) {
		x.rec.add(Event{Conn: f.name, Kind: EvBad, Text: "the first CONNECT goes over a connection that is older than its request"})
	}
	return f
}

// ended writes down how a connection ended. A reset comes with the bytes that
// the lab's TCP got before it.
func (x *exchange) ended(l *link, name, kind, dir string, off int64, text string) {
	if got, ok := l.arrived(); ok && kind == EvReset {
		e := Event{Conn: name, Kind: EvTCP, Off: got, Num: l.written.Load()}
		if !l.tls() && l.read.Load() < got {
			e.Text = "unread"
		}
		x.rec.add(e)
	}
	x.rec.add(Event{Conn: name, Kind: kind, Dir: dir, Off: off, Text: text})
}

// readLog reads what the proxy has written since the last call, and gives each
// line `tunnel closed` to its exchange.
func (r *rig) readLog() {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	data := r.proxy.OutputFrom(r.logged)
	r.logged += len(data)
	r.rest = append(r.rest, data...)
	for {
		line, rest, ok := bytes.Cut(r.rest, []byte("\n"))
		if !ok {
			return
		}
		r.rest = rest
		var f struct {
			Level    string `json:"level"`
			Msg      string `json:"msg"`
			Client   string `json:"client_addr"`
			Target   string `json:"target"`
			Upstream string `json:"upstream_addr"`
			Reason   string `json:"reason"`
			Up       *int64 `json:"bytes_up"`
			Down     *int64 `json:"bytes_down"`
		}
		if json.Unmarshal(line, &f) != nil || f.Msg != "tunnel closed" {
			continue
		}
		r.mu.Lock()
		var x *exchange
		for _, c := range r.clients[f.Client] { // an address can come again
			if x == nil || sameTarget(f.Target, c.target) {
				x = c
			}
		}
		r.mu.Unlock()
		if x == nil {
			continue // of a client that is no exchange
		}
		want := ""
		if x.sc.Mode == "upstream" {
			want = r.upstreamAddr
		}
		var bad string
		switch {
		case f.Level != "INFO":
			bad = "its level is " + f.Level
		case !sameTarget(f.Target, x.target):
			bad = "its target is " + f.Target
		case f.Upstream != want || x.sc.Mode == "direct" && bytes.Contains(line, []byte(`"upstream_addr"`)):
			bad = "its upstream_addr is " + f.Upstream
		case f.Up == nil || f.Down == nil:
			bad = "a count is missing"
		case bytes.Contains(line, []byte("/trap")):
			bad = "it has bytes of the tunnel"
		}
		if x.rec.has(EvDone, "") && x.rec.has(EvLog, "") {
			r.mu.Lock()
			r.stray = append(r.stray, "TUNNEL-20: a second line `tunnel closed` for a tunnel")
			r.mu.Unlock()
			continue
		}
		e := Event{Conn: "p", Kind: EvLog, Text: f.Reason}
		if f.Up != nil && f.Down != nil {
			e.Off, e.Num = *f.Up, *f.Down
		}
		x.rec.add(e)
		if bad != "" {
			x.rec.add(Event{Conn: "log", Kind: EvBad, Text: bad})
		}
	}
}

// crowdKind is what client number i does that takes a place.
func crowdKind(s *Scenario, i int) string {
	if s.Full {
		return "open"
	}
	kinds := []string{"open", "half", "idle", "refuse", "open", "wait"}
	return kinds[(s.Index+i)%len(kinds)]
}

// fill takes every place that the proxy has for clients (TUNNEL-19). The
// returned function lets all of them go.
func (x *exchange) fill() (func(), error) {
	stop := func() {
		for _, c := range x.crowd {
			_ = c.SetLinger(0)
			_ = c.Close()
		}
	}
	for i := range x.sc.Crowd {
		kind := crowdKind(x.sc, i)
		c, err := net.DialTimeout("tcp", x.rig.proxy.Addr, 2*time.Second)
		if err != nil {
			return stop, err
		}
		x.crowd = append(x.crowd, c.(*net.TCPConn))
		if kind == "idle" {
			continue
		}
		name := kind
		if kind == "half" {
			name = "open"
		}
		_, _ = c.Write([]byte(request("good", name+".fill.test:443", 0)))
		if kind != "wait" {
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 1024)
			n, err := c.Read(buf)
			if err != nil || kind != "refuse" && !bytes.HasPrefix(buf[:n], []byte("HTTP/1.1 200")) {
				return stop, fmt.Errorf("a client of the kind %q got %q, %v", kind, buf[:n], err)
			}
		}
		if kind == "half" {
			_ = c.(*net.TCPConn).CloseWrite()
		}
	}
	time.Sleep(100 * time.Millisecond) // an idle one gives no sign that it is served
	return stop, nil
}

func (x *exchange) lastFar() *farSide {
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.far) == 0 {
		return nil
	}
	return x.far[len(x.far)-1]
}

func (f *farSide) state() (reply string, over bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reply, f.over
}

func (f *farSide) set(reply string, over bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reply, f.over = reply, over
}

func (f *farSide) ask(raw string) {
	h := parseHead(raw)
	if line := strings.Fields(h.start); len(line) != 3 || line[0] != "CONNECT" || !sameTarget(line[1], f.x.target) {
		f.x.rec.add(Event{Conn: f.name, Kind: EvBad, Text: "a request that the client did not make: " + h.start})
		return
	}
	f.raw.Store(f.link.read.Load())
	f.set("", false)
	n := 0
	f.x.mu.Lock()
	f.asks++
	for _, o := range f.x.far {
		n += o.asks
	}
	f.x.mu.Unlock()
	token, err := negotiateToken(h.fields.Get("Proxy-Authorization"))
	text := h.start
	if err == nil && len(token) > 0 {
		text += " token " + digest(string(token))
	}
	f.x.rec.add(Event{Conn: f.name, Kind: EvAsk, Num: int64(n), Text: text})
}

// payload checks bytes that arrived at the far side.
func (f *farSide) payload(data []byte) {
	if f.upGot == 0 && !f.link.tls() {
		// Whatever was read before belongs to the header section.
		f.raw.Store(f.link.read.Load() - int64(len(data)))
	}
	if i := f.x.up.check(f.upGot, data); i >= 0 {
		f.x.rec.add(Event{Conn: f.name, Kind: EvBad, Dir: "up", Off: f.upGot + int64(i), Text: excerpt(data[i:])})
	}
	f.upGot += int64(len(data))
	f.x.rec.add(Event{Conn: f.name, Kind: EvArr, Dir: "up", Off: f.upGot})
}

func excerpt(b []byte) string { return string(b[:min(len(b), 60)]) }

func newExchange(r *rig, sc *Scenario) *exchange {
	r.mu.Lock()
	r.next++
	id := r.next
	x := &exchange{rig: r, sc: sc, id: id}
	r.live[id] = x
	r.mu.Unlock()
	x.rec = newRecord(sc, id)
	x.up = stream{ex: id, id: streamUp, text: strings.ReplaceAll(sc.UpText, "{id}", fmt.Sprint(id))}
	x.down = stream{ex: id, id: streamDown}
	x.body = stream{ex: id, id: streamBody}
	return x
}

// open starts the far side of a direct exchange and names the target.
func (x *exchange) open() error {
	x.target = fmt.Sprintf("x%d.test:443", x.id)
	if x.sc.Mode != "direct" {
		return nil
	}
	switch x.sc.Far {
	case "refuse":
		x.target = x.rig.closed
	case "ignore":
		x.target = x.rig.dead
	case "nxdomain":
		x.target = fmt.Sprintf("x%d.invalid:443", x.id)
	default:
		ln, err := listen(false)
		if err != nil {
			return err
		}
		x.ln = ln
		x.target = ln.Addr().String()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				raw := c.(*net.TCPConn)
				f := x.addFar(newLink(raw, raw))
				go func() {
					if kind, detail := f.link.readLoop(f.payload); kind != "" {
						x.ended(f.link, f.name, kind, "up", f.upGot, detail)
					}
				}()
			}
		}()
	}
	return nil
}

// connect opens the client's connection and sends the CONNECT.
func (x *exchange) connect(ctx context.Context) error {
	d := net.Dialer{Timeout: 5 * time.Second, Control: control(x.sc.Block)}
	started := x.rec.now()
	c, err := d.DialContext(ctx, "tcp", x.rig.proxy.Addr)
	if err != nil {
		return err
	}
	if x.sc.Full {
		x.rec.add(Event{Conn: "c", Kind: EvFull, Num: int64(x.sc.Crowd), T0: started})
	}
	raw := c.(*net.TCPConn)
	x.mu.Lock()
	x.client = newLink(raw, raw)
	x.mu.Unlock()
	x.rig.mu.Lock()
	name := raw.LocalAddr().String()
	x.rig.clients[name] = append(x.rig.clients[name], x)
	x.rig.mu.Unlock()
	go func() {
		if kind, detail := x.client.readLoop(x.fromProxy); kind != "" {
			text := detail
			if x.cBody != nil {
				if x.cBody.framing == "close" && kind == EvEnd {
					x.rec.add(Event{Conn: "c", Kind: EvWhole, Off: x.cBody.content, Text: "close"})
				}
				if !x.cBody.whole && x.cBody.framing != "close" {
					text = "cut"
				}
			}
			x.ended(x.client, "c", kind, "down", x.downGot, text)
		}
	}()
	req := []byte(request(x.sc.Request, x.target, x.sc.Index))
	early := make([]byte, x.sc.Early)
	x.up.fill(0, early)
	x.upOff = int64(len(early))
	time.Sleep(x.sc.Hold)
	x.client.do(func() {
		if x.sc.Split {
			cut := len(req) - 3
			if x.client.write(req[:cut]) != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
			req = req[cut:]
		}
		if x.sc.Crowd > 0 && !x.sc.Full {
			x.rec.add(Event{Conn: "c", Kind: EvFull, Num: int64(x.sc.Crowd)})
		} else if !x.sc.Full {
			x.rec.add(Event{Conn: "c", Kind: EvConnect, Text: x.sc.Request})
		}
		if len(early) > 0 {
			x.rec.add(Event{Conn: "c", Kind: EvSend, Dir: "up", Off: int64(len(early))})
		}
		if x.client.write(append(req, early...)) != nil {
			return
		}
		if x.sc.EndEarly {
			x.rec.add(Event{Conn: "c", Kind: EvFin, Dir: "up"})
			x.client.endWrite()
		}
	})
	if x.sc.Full {
		return nil
	}
	if n := x.sc.Crowd; n > 0 {
		time.Sleep(crowdWait)
		x.rec.add(Event{Conn: "c", Kind: EvConnect, Text: x.sc.Request})
		one, tunnel := x.crowd[0], crowdKind(x.sc, 0) == "half"
		for i := range x.crowd {
			// Its reset is surely seen, also by a proxy that has TUNNEL-15 wrong.
			if k := crowdKind(x.sc, i); k == "open" || k == "idle" {
				one, tunnel = x.crowd[i], k == "open"
			}
		}
		for len(x.rig.freed) > 0 {
			<-x.rig.freed
		}
		_ = one.SetLinger(0)
		_ = one.Close()
		// A tunnel holds its place until the proxy has closed it, F later at the latest.
		if tunnel {
			select {
			case <-x.rig.freed:
			case <-time.After(x.rig.own.opt.LimitF + Hard):
			}
			x.rec.add(Event{Conn: "c", Kind: EvFree})
		}
	}
	return nil
}

// crowdWait is how long a client without a place is watched. It is less than the
// shortest final drain, whose client keeps its place.
const crowdWait = 300 * time.Millisecond

// fromProxy reads the client's connection: interim responses, the final header
// section, and then the tunnel or the refusal.
func (x *exchange) fromProxy(data []byte) {
	if x.final == nil {
		x.cHead = append(x.cHead, data...)
		for x.final == nil {
			end := bytes.Index(x.cHead, []byte("\r\n\r\n"))
			if end < 0 {
				return
			}
			raw := string(x.cHead[:end+4])
			x.cHead = x.cHead[end+4:]
			h := parseHead(raw)
			if h.status >= 100 && h.status < 200 {
				x.rec.add(Event{Conn: "c", Kind: EvInterim, Num: int64(h.status), Text: raw})
				continue
			}
			x.final = &h
			x.status.Store(int64(h.status))
			if h.status/100 != 2 {
				x.cBody = newBody(h)
			}
			x.rec.add(Event{Conn: "c", Kind: EvHead, Num: int64(h.status), Text: raw})
			if x.cBody != nil && x.cBody.bad != "" {
				x.rec.add(Event{Conn: "c", Kind: EvBad, Text: x.cBody.bad})
			}
			if x.cBody != nil && x.cBody.whole {
				x.rec.add(Event{Conn: "c", Kind: EvWhole, Text: x.cBody.framing})
			}
		}
		data = x.cHead
		if len(data) == 0 {
			return
		}
	}
	if x.cBody == nil {
		if i := x.down.check(x.downGot, data); i >= 0 {
			x.rec.add(Event{Conn: "c", Kind: EvBad, Dir: "down", Off: x.downGot + int64(i), Text: excerpt(data[i:])})
		}
		x.downGot += int64(len(data))
		x.rec.add(Event{Conn: "c", Kind: EvArr, Dir: "down", Off: x.downGot})
		return
	}
	before, was := x.cBody.content, x.cBody.whole
	got := x.cBody.take(data)
	if x.cBody.bad != "" {
		x.rec.add(Event{Conn: "c", Kind: EvBad, Off: x.cBody.content, Text: x.cBody.bad + ": " + excerpt(data)})
	}
	if len(got) > 0 {
		text := ""
		if x.remote() {
			if i := x.body.check(before, got); i >= 0 {
				x.rec.add(Event{Conn: "c", Kind: EvBad, Off: before + int64(i), Text: excerpt(got[i:])})
			}
		} else if before == 0 {
			text = excerpt(got)
		}
		x.rec.add(Event{Conn: "c", Kind: EvRefBody, Off: x.cBody.content, Text: text})
	}
	if x.cBody.whole && !was {
		x.rec.add(Event{Conn: "c", Kind: EvWhole, Off: x.cBody.content, Text: x.cBody.framing})
	}
}

// remote reports whether the client is reading the upstream's own refusal.
func (x *exchange) remote() bool {
	if x.final.status != 403 {
		return false
	}
	f := x.lastFar()
	if f == nil {
		return false
	}
	reply, _ := f.state()
	return reply == "refusal"
}

// step does one act. It returns false if the act is impossible by now.
func (x *exchange) step(st Step) bool {
	switch st.Who {
	case "proxy":
		x.rec.add(Event{Conn: "p", Kind: EvSignal})
		_ = x.rig.proxy.Signal(syscall.SIGTERM)
		return true
	case "client":
		return x.act(st, x.client, "c", "up", x.up, &x.upOff)
	}
	f := x.lastFar()
	if f == nil {
		return false
	}
	switch st.Op {
	case "reply":
		return f.answer(st)
	case "rest":
		if reply, _ := f.state(); f.size == 0 || reply != "challenge" {
			return false
		}
		size := f.size
		f.size = 0
		f.link.do(func() {
			x.rec.add(Event{Conn: f.name, Kind: EvRest})
			buf := make([]byte, size)
			x.body.fill(0, buf)
			f.set("challenge", true)
			f.sent.Add(size)
			_ = f.link.write(buf)
		})
		return true
	case "body", "bodyend":
		return f.content(st)
	}
	return x.act(st, f.link, f.name, "down", x.down, &x.downOff)
}

func (x *exchange) act(st Step, l *link, name, dir string, s stream, off *int64) bool {
	if l.closed.Load() {
		return false
	}
	switch st.Op {
	case "send":
		x.send(l, name, dir, s, off, int64(st.N), nil)
	case "fin":
	case "rst":
		// What the proxy holds now is outstanding (TUNNEL-15).
		if e, ok := x.probe(dir); ok {
			x.rec.add(e)
		}
		e := Event{Conn: name, Kind: EvRst, Dir: dir}
		// A reply that still waits in the queue has not been sent, whatever the record says.
		if p, err := l.peer(); err == nil && p.counters && !l.tls() && l.pending.Load() == 0 && p.rx == 0 && p.received >= l.accepted.Load() && l.accepted.Load() > 0 {
			e.Text = "read" // the proxy has read all that was sent
		}
		x.rec.add(e)
		l.reset()
	case "barefin":
		x.rec.add(Event{Conn: name, Kind: EvRst, Dir: dir, Text: "FIN without close_notify"})
		_ = l.raw.CloseWrite()
	case "late":
		return x.late()
	case "pause":
		x.rec.add(Event{Conn: name, Kind: EvPause, Dir: dir})
		l.pause(true)
	case "resume":
		x.rec.add(Event{Conn: name, Kind: EvResume, Dir: dir})
		l.pause(false)
	default:
		return false
	}
	if st.Fin || st.Op == "fin" {
		l.do(func() {
			if l.closed.Load() {
				return
			}
			x.rec.add(Event{Conn: name, Kind: EvFin, Dir: dir})
			l.endWrite()
		})
	}
	return true
}

// send queues n bytes of payload, behind first if that is not nil.
func (x *exchange) send(l *link, name, dir string, s stream, off *int64, n int64, first []byte) {
	from := *off
	*off += n
	l.do(func() {
		buf := make([]byte, 64<<10)
		for at := from; at < from+n || first != nil; {
			part := buf[:min(int64(len(buf)), from+n-at)]
			s.fill(at, part)
			at += int64(len(part))
			if l.closed.Load() {
				return
			}
			if len(part) > 0 {
				x.rec.add(Event{Conn: name, Kind: EvSend, Dir: dir, Off: at})
			}
			if first != nil {
				part = append(first, part...)
				first = nil
			}
			if l.write(part) != nil {
				return
			}
		}
	})
}

// answer sends a header section of the upstream proxy. For an agreement N
// bytes of payload share its write, for a refusal N bytes are announced.
func (f *farSide) answer(st Step) bool {
	x := f.x
	class := classOf(st.Arg)
	if reply, _ := f.state(); reply != "" && reply != "interim" || f.asks == 0 || f.link.closed.Load() {
		return false
	}
	f.set(class, false)
	f.chunked = st.Arg == "403te"
	text := replies[st.Arg]
	if strings.Contains(text, "%d") {
		text = fmt.Sprintf(text, st.N)
		f.size = int64(st.N)
	}
	raw := []byte(text)
	switch {
	case class == "agreement":
		f.link.do(func() {
			f.sent.Add(int64(len(raw)))
			x.rec.add(Event{Conn: f.name, Kind: EvReply, Text: st.Arg})
		})
		x.send(f.link, f.name, "down", x.down, &x.downOff, int64(st.N), raw)
	default:
		f.link.do(func() {
			x.rec.add(Event{Conn: f.name, Kind: EvReply, Text: st.Arg})
			f.sent.Add(int64(len(raw)))
			if st.N == 0 && (class == "challenge" || sized(st.Arg)) {
				f.set(class, true)
				kind := EvRest
				if class == "refusal" {
					kind = EvBodyEnd
				}
				x.rec.add(Event{Conn: f.name, Kind: kind})
			}
			_ = f.link.write(raw)
		})
	}
	if st.Fin {
		f.link.do(func() {
			x.rec.add(Event{Conn: f.name, Kind: EvFin, Dir: "down"})
			f.link.endWrite()
		})
	}
	return true
}

// content sends a part of a refusal, or its end.
func (f *farSide) content(st Step) bool {
	x := f.x
	if reply, over := f.state(); reply != "refusal" || over || f.link.closed.Load() {
		return false
	}
	n := int64(st.N)
	if f.size > 0 { // a length was announced
		if st.Op == "bodyend" {
			n = f.size - x.bodyOff
		}
		n = min(n, f.size-x.bodyOff)
		if n <= 0 {
			return false
		}
	} else if st.Op == "bodyend" {
		n = 0
	}
	from := x.bodyOff
	x.bodyOff += n
	end := st.Op == "bodyend" || f.size > 0 && x.bodyOff == f.size
	f.set("refusal", end)
	f.link.do(func() {
		if f.link.closed.Load() {
			return
		}
		buf := make([]byte, n)
		x.body.fill(from, buf)
		if f.chunked && n > 0 {
			buf = []byte(fmt.Sprintf("%x\r\n%s\r\n", n, buf))
		}
		if f.chunked && end {
			buf = append(buf, "0\r\n\r\n"...)
		}
		if n > 0 {
			x.rec.add(Event{Conn: f.name, Kind: EvBody, Off: from + n})
		}
		if end {
			x.rec.add(Event{Conn: f.name, Kind: EvBodyEnd})
		}
		if len(buf) > 0 && f.link.write(buf) != nil {
			return
		}
		if end && f.size == 0 && !f.chunked || st.Fin {
			f.link.endWrite()
		}
	})
	return true
}

// probe reads from the kernel how much of a stream the proxy has received and
// how much it has passed on. It returns false while the numbers move.
func (x *exchange) probe(dir string) (Event, bool) {
	f := x.lastFar()
	if f == nil || f.link.tls() || x.client == nil || x.status.Load()/100 != 2 {
		return Event{}, false
	}
	src, dst := x.client, f.link
	before := int64(len(request(x.sc.Request, x.target, x.sc.Index)))
	if dir == "down" {
		src, dst = f.link, x.client
		before = f.sent.Load()
	}
	sample := func() (received, passed int64, ok bool) {
		if src.closed.Load() || dst.closed.Load() {
			return 0, 0, false
		}
		in, err1 := src.peer()
		outSock, err2 := dst.peer()
		if err1 != nil || err2 != nil || !in.counters || !outSock.counters {
			return 0, 0, false
		}
		// The counters of the kernel are exact. What waits for an
		// acknowledgement may have been read already.
		// They count a FIN as a byte, which only comes after all others.
		received = min(in.received-in.rx, src.accepted.Load()) - before
		if dir == "up" {
			passed = outSock.written - f.raw.Load()
		} else {
			passed = x.downGotSafe() + outSock.written - dst.read.Load()
		}
		return received, passed, true
	}
	r1, p1, ok1 := sample()
	r2, p2, ok2 := sample()
	if !ok1 || !ok2 || r1 != r2 || p1 != p2 {
		return Event{}, false
	}
	return Event{Conn: "p", Kind: EvProbe, Dir: dir, Off: max(r1, 0), Num: max(p1, 0)}, true
}

func (x *exchange) downGotSafe() int64 {
	var got int64
	for _, e := range x.rec.snapshot() {
		if e.Kind == EvArr && e.Dir == "down" {
			got = e.Off
		}
	}
	return got
}

// ready reports whether the condition of a step holds.
func (x *exchange) ready(cond string) bool {
	name, arg, _ := strings.Cut(cond, ":")
	n, _ := strconv.Atoi(arg)
	switch name {
	case "":
		return true
	case "connected":
		return x.rec.has(EvConn, "")
	case "asked":
		return x.rec.count(EvAsk) >= max(n, 1)
	case "answered":
		return x.rec.has(EvHead, "")
	case "quiet": // everything that was sent is received by the proxy
		empty := func(l *link) bool {
			p, err := l.peer()
			return l.closed.Load() || err == nil && p.counters && p.rx == 0
		}
		f := x.lastFar()
		return empty(x.client) && (f == nil || empty(f.link))
	case "blocked":
		return x.blocked("up") || x.blocked("down")
	}
	return false
}

// blocked reports whether the proxy holds bytes of a stream that it cannot
// pass on: the lab's own writer is stuck and nothing moves.
func (x *exchange) blocked(dir string) bool {
	if f := x.lastFar(); f != nil && f.link.tls() {
		return dir == "up" && x.still(f)
	}
	e, ok := x.probe(dir)
	if !ok || e.Off <= e.Num {
		return false
	}
	time.Sleep(15 * time.Millisecond)
	again, ok := x.probe(dir)
	if !ok || again.Off != e.Off || again.Num != e.Num {
		return false
	}
	x.probed(again)
	return true
}

// still is what blocked can tell about a TLS link, whose bytes it cannot count:
// bytes wait in front of the proxy and nothing moves.
func (x *exchange) still(f *farSide) bool {
	sample := func() ([6]int64, bool) {
		a, _ := x.client.peer()
		b, _ := f.link.peer()
		if !a.counters || !b.counters {
			return [6]int64{}, false
		}
		_, m := x.client.queued()
		_, n := f.link.queued()
		return [6]int64{a.rx + m, b.rx + n, a.tx, b.tx, x.client.read.Load(), f.link.read.Load()}, true
	}
	first, ok := sample()
	if !ok || first[0]+first[1] == 0 {
		return false
	}
	time.Sleep(60 * time.Millisecond)
	second, ok := sample()
	return ok && first == second
}

func (x *exchange) await(cond string, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for !x.ready(cond) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(200 * time.Microsecond)
	}
	return true
}

func (x *exchange) finish() {
	x.rig.mu.Lock()
	delete(x.rig.live, x.id)
	x.rig.over[x.id] = time.Now()
	x.rig.mu.Unlock()
	if x.ln != nil {
		_ = x.ln.Close()
	}
	if x.client != nil {
		x.client.close()
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, f := range x.far {
		f.link.close()
	}
}

// late opens a second connection and asks for a tunnel. After the signal to
// stop nothing may come of it.
func (x *exchange) late() bool {
	target := fmt.Sprintf("x%d.late.test:443", x.id)
	if x.ln != nil {
		target = x.target
	}
	go func() {
		c, err := net.DialTimeout("tcp", x.rig.proxy.Addr, time.Second)
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte(request("good", target, 0)))
		_ = c.SetReadDeadline(time.Now().Add(Hard))
		buf := make([]byte, 64)
		if n, _ := c.Read(buf); bytes.HasPrefix(buf[:n], []byte("HTTP/1.1 2")) {
			x.rec.add(Event{Conn: "p", Kind: EvBad, Text: "a CONNECT sent after the signal was admitted"})
		}
	}()
	return true
}
