package env

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/krb"
)

type KDCProxyOptions struct {
	DropProofAnswers  bool
	ResetProofAnswers bool
	DeclineRenewal    bool
}

type KDCProxy struct {
	target string
	realm  string
	opts   KDCProxyOptions

	tcp net.Listener
	udp net.PacketConn

	proofReqs    atomic.Int64
	renewReqs    atomic.Int64
	dropProof    atomic.Bool
	serviceError atomic.Int32
	proofError   atomic.Int32
	delay        atomic.Int64

	mu              sync.Mutex
	closed          bool
	asked           []kdcExchange
	lastProof       time.Time
	conns           map[net.Conn]struct{}
	asSeen          map[string]bool
	tgsSeen         map[string]bool
	proofSeen       map[string]bool
	asGranted       map[string]bool
	renewGranted    map[string]bool
	serviceGranted  map[string]bool
	asDistinct      int
	tgsDistinct     int
	proofDistinct   int
	asGrantCount    int
	renewGrantCnt   int
	serviceGrantCnt int

	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func (k *KDC) Script(opts KDCProxyOptions) (*KDCProxy, error) {
	return k.ScriptOn(0, opts)
}

func (k *KDC) ScriptOn(port int, opts KDCProxyOptions) (*KDCProxy, error) {
	if k == nil || k.port <= 0 {
		return nil, errors.New("scripted KDC relay needs a started KDC")
	}
	p, err := startKDCProxy(fmt.Sprintf("127.0.0.1:%d", k.port), k.Realm, port, opts)
	if err != nil {
		return nil, err
	}
	if err := rewriteKrb5KDC(k.Krb5Conf, p.Port()); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

func HoldPort(port int) (release func(), err error) {
	return HoldLoopbackPort(port, 1)
}

func HoldLoopbackPort(port int, last byte) (release func(), err error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	// Old connections of others may still have the port in TIME_WAIT.
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	// A process that the lab is starting has a copy of the old listener until it
	// runs its own program.
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		err = syscall.Bind(fd, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, last}})
		if err == nil {
			return sync.OnceFunc(func() { _ = syscall.Close(fd) }), nil
		}
		if !errors.Is(err, syscall.EADDRINUSE) || time.Now().After(deadline) {
			_ = syscall.Close(fd)
			return nil, err
		}
	}
}

func startKDCProxy(target, realm string, want int, opts KDCProxyOptions) (*KDCProxy, error) {
	var tcp net.Listener
	var udp net.PacketConn
	for range 30 {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", want))
		if err != nil {
			return nil, err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			_ = ln.Close()
			continue
		}
		tcp, udp = ln, pc
		break
	}
	if tcp == nil || udp == nil {
		return nil, errors.New("could not bind KDC relay on one TCP/UDP port")
	}
	p := &KDCProxy{
		target: target, realm: realm, opts: opts, tcp: tcp, udp: udp, done: make(chan struct{}),
		conns:  make(map[net.Conn]struct{}),
		asSeen: make(map[string]bool), tgsSeen: make(map[string]bool), proofSeen: make(map[string]bool),
		asGranted: make(map[string]bool), renewGranted: make(map[string]bool),
		serviceGranted: make(map[string]bool),
	}
	p.dropProof.Store(opts.DropProofAnswers)
	p.wg.Go(func() {
		for {
			c, err := p.tcp.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			closed := p.closed
			if !closed {
				p.conns[c] = struct{}{}
			}
			p.mu.Unlock()
			if closed {
				_ = c.Close()
				return
			}
			p.wg.Go(func() {
				defer func() {
					p.mu.Lock()
					delete(p.conns, c)
					p.mu.Unlock()
				}()
				p.handleTCP(c)
			})
		}
	})
	p.wg.Go(func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := p.udp.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			p.wg.Go(func() { p.handleUDP(pkt, addr) })
		}
	})
	return p, nil
}

func (p *KDCProxy) Port() int {
	return p.tcp.Addr().(*net.TCPAddr).Port
}

func (p *KDCProxy) SetDropProofAnswers(on bool) { p.dropProof.Store(on) }

func (p *KDCProxy) SetDelay(d time.Duration) { p.delay.Store(int64(d)) }

func (p *KDCProxy) ProofRequests() int { return int(p.proofReqs.Load()) }

func (p *KDCProxy) LastProof() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastProof
}

func (p *KDCProxy) RenewRequests() int { return int(p.renewReqs.Load()) }

func (p *KDCProxy) RenewGranted() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.renewGrantCnt
}

func (p *KDCProxy) DistinctASRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asDistinct
}

func (p *KDCProxy) DistinctProofRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.proofDistinct
}

func (p *KDCProxy) ProofsOnlyHere(other *KDCProxy) int {
	other.mu.Lock()
	shared := maps.Clone(other.proofSeen)
	other.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for key := range p.proofSeen {
		if !shared[key] {
			n++
		}
	}
	return n
}

func (p *KDCProxy) DistinctTGSRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tgsDistinct
}

func (p *KDCProxy) ASGranted() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asGrantCount
}

func (p *KDCProxy) ServiceGranted() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.serviceGrantCnt
}

type kdcExchange struct {
	start, end time.Time
	as         bool
	unknown    bool
}

func (p *KDCProxy) FirstAS() (start, released time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, x := range p.asked {
		if x.as && start.IsZero() {
			start = x.start
		}
		if x.unknown && (released.IsZero() || x.end.Before(released)) {
			released = x.end
		}
	}
	return
}

func (p *KDCProxy) Requests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.asked)
}

func (p *KDCProxy) SlowestAnswer(since time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	var slowest time.Duration
	for _, x := range p.asked {
		switch {
		case x.end.IsZero():
			slowest = max(slowest, time.Since(x.start))
		case x.end.After(since):
			slowest = max(slowest, x.end.Sub(x.start))
		}
	}
	return slowest
}

func (p *KDCProxy) SetServiceError(code int) { p.serviceError.Store(int32(code)) }
func (p *KDCProxy) SetProofError(code int)   { p.proofError.Store(int32(code)) }

func (p *KDCProxy) ask(roundTrip func(target string, req []byte) ([]byte, error), req []byte) ([]byte, error) {
	p.mu.Lock()
	n := len(p.asked)
	p.asked = append(p.asked, kdcExchange{start: time.Now(), as: len(req) > 0 && req[0] == krb.TagASReq})
	p.mu.Unlock()
	var reply []byte
	var err error
	proof, service := p.proofError.Load(), p.serviceError.Load()
	switch {
	case proof != 0 && p.isProofAS(req):
		reply = scriptedKDCError(p.realm, int(proof))
	case service != 0 && len(req) > 0 && req[0] == 0x6c && !p.isRenew(req):
		reply = scriptedKDCError(p.realm, int(service))
	default:
		reply, err = roundTrip(p.target, req)
	}
	if delay := time.Duration(p.delay.Load()); delay > 0 {
		select {
		case <-time.After(delay):
		case <-p.done:
			return nil, net.ErrClosed
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.asked[n].as {
		if tag, content, _, ok := krb.DER(reply); ok && tag == krb.TagError {
			p.asked[n].unknown = krb.Number(krb.Field(krb.Inside(content, 0x30), 6)) == 6
		}
	}
	p.asked[n].end = time.Now()
	return reply, err
}

func (p *KDCProxy) Close() {
	p.closeOnce.Do(func() {
		close(p.done)
		_ = p.tcp.Close()
		_ = p.udp.Close()
		p.mu.Lock()
		p.closed = true
		for c := range p.conns {
			_ = c.Close()
		}
		p.mu.Unlock()
	})
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func rewriteKrb5KDC(path string, port int) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	replaced := false
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if !strings.Contains(t, "=") {
			continue
		}
		key, _, _ := strings.Cut(t, "=")
		if strings.TrimSpace(key) == "kdc" {
			lines[i] = fmt.Sprintf(" kdc = 127.0.0.1:%d", port)
			replaced = true
		}
	}
	if !replaced {
		return fmt.Errorf("no kdc line in %s", path)
	}
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600)
}

func (p *KDCProxy) noteRequest(body []byte, renew, proof bool) {
	if proof {
		p.proofReqs.Add(1)
	}
	if renew {
		p.renewReqs.Add(1)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	key := string(body)
	if proof {
		p.lastProof = time.Now()
	}
	if proof && !p.proofSeen[key] {
		p.proofSeen[key] = true
		p.proofDistinct++
	}
	switch {
	case len(body) > 0 && body[0] == 0x6a:
		if !p.asSeen[key] {
			p.asSeen[key] = true
			p.asDistinct++
		}
	case len(body) > 0 && body[0] == 0x6c:
		if !p.tgsSeen[key] {
			p.tgsSeen[key] = true
			p.tgsDistinct++
		}
	}
}

func (p *KDCProxy) noteReply(req, body []byte, renew bool) {
	if len(body) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	key := string(req)
	switch body[0] {
	case 0x6b: // AS_REP.
		if !p.asGranted[key] {
			p.asGranted[key] = true
			p.asGrantCount++
		}
	case 0x6d: // TGS_REP.
		if renew {
			if !p.renewGranted[key] {
				p.renewGranted[key] = true
				p.renewGrantCnt++
			}
		} else if !p.serviceGranted[key] {
			p.serviceGranted[key] = true
			p.serviceGrantCnt++
		}
	}
}

func (p *KDCProxy) handleTCP(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > 1<<20 {
			return
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(br, body); err != nil {
			return
		}
		renew := p.isRenew(body)
		proof := p.isProofAS(body)
		p.noteRequest(body, renew, proof)
		if renew && p.opts.DeclineRenewal {
			if err := writeKDCFrame(c, scriptedKDCError(p.realm, 12)); err != nil {
				return
			}
			continue
		}
		reply, err := p.ask(kdcRoundTripTCP, body)
		if err != nil {
			return
		}
		p.noteReply(body, reply, renew)
		if p.opts.ResetProofAnswers && proof {
			_ = c.(*net.TCPConn).SetLinger(0)
			return
		}
		if p.dropProof.Load() && proof {
			continue
		}
		if err := writeKDCFrame(c, reply); err != nil {
			return
		}
	}
}

func (p *KDCProxy) handleUDP(pkt []byte, addr net.Addr) {
	renew := p.isRenew(pkt)
	proof := p.isProofAS(pkt)
	p.noteRequest(pkt, renew, proof)
	if renew && p.opts.DeclineRenewal {
		_, _ = p.udp.WriteTo(scriptedKDCError(p.realm, 12), addr)
		return
	}
	reply, err := p.ask(kdcRoundTripUDP, pkt)
	if err != nil {
		return
	}
	p.noteReply(pkt, reply, renew)
	if (p.dropProof.Load() || p.opts.ResetProofAnswers) && proof {
		return
	}
	_, _ = p.udp.WriteTo(reply, addr)
}

func writeKDCFrame(c net.Conn, body []byte) error {
	if len(body) == 0 || len(body) > 1<<20 {
		return errors.New("bad KDC reply length")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	if _, err := c.Write(hdr[:]); err != nil {
		return err
	}
	_, err := c.Write(body)
	return err
}

func kdcRoundTripTCP(target string, req []byte) ([]byte, error) {
	c, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeKDCFrame(c, req); err != nil {
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > 1<<20 {
		return nil, errors.New("bad KDC reply")
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(c, reply); err != nil {
		return nil, err
	}
	return reply, nil
}

func kdcRoundTripUDP(target string, req []byte) ([]byte, error) {
	c, err := net.DialTimeout("udp", target, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 65536)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (p *KDCProxy) isProofAS(body []byte) bool {
	if len(body) == 0 || body[0] != 0x6a { // KRB_AS_REQ (APPLICATION 10).
		return false
	}
	outer, ok := derRead(body)
	if !ok || outer.tag != 0x6a {
		return false
	}
	seq, ok := derRead(outer.content)
	if !ok || seq.tag != 0x30 {
		return false
	}
	pad, ok := derChild(seq.content, 0xa3)
	if !ok {
		return false
	}
	paSeq, ok := derRead(pad)
	if !ok || paSeq.tag != 0x30 {
		return false
	}
	for rest := paSeq.content; len(rest) > 0; {
		item, ok := derRead(rest)
		if !ok || item.tag != 0x30 {
			return false
		}
		rest = rest[item.size:]
		pa, ok := derChild(item.content, 0xa1)
		if !ok {
			continue
		}
		iv, ok := derRead(pa)
		if !ok || iv.tag != 0x02 {
			continue
		}
		v := 0
		for _, b := range iv.content {
			v = v<<8 | int(b)
		}
		if v == 2 { // PA-ENC-TIMESTAMP.
			return true
		}
	}
	return false
}

func (p *KDCProxy) isRenew(body []byte) bool {
	if len(body) == 0 || body[0] != 0x6c { // KRB_TGS_REQ (APPLICATION 12).
		return false
	}
	outer, ok := derRead(body)
	if !ok || outer.tag != 0x6c {
		return false
	}
	seq, ok := derRead(outer.content)
	if !ok || seq.tag != 0x30 {
		return false
	}
	reqBody, ok := derChild(seq.content, 0xa4)
	if !ok {
		return false
	}
	bodySeq, ok := derRead(reqBody)
	if !ok || bodySeq.tag != 0x30 {
		return false
	}
	opts, ok := derChild(bodySeq.content, 0xa0)
	if !ok {
		return false
	}
	bits, ok := derRead(opts)
	if !ok || bits.tag != 0x03 || len(bits.content) < 2 {
		return false
	}
	unused := int(bits.content[0])
	flags := bits.content[1:]
	bitLen := len(flags)*8 - unused
	const renewBit = 30
	if renewBit >= bitLen {
		return false
	}
	return flags[renewBit/8]&(1<<uint(7-renewBit%8)) != 0
}

type derValue struct {
	tag     byte
	content []byte
	size    int
}

func derRead(b []byte) (derValue, bool) {
	if len(b) < 2 {
		return derValue{}, false
	}
	tag := b[0]
	idx := 1
	l := int(b[idx])
	idx++
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 4 || len(b) < idx+n {
			return derValue{}, false
		}
		l = 0
		for i := 0; i < n; i++ {
			l = l<<8 | int(b[idx+i])
		}
		idx += n
	}
	if l < 0 || idx+l > len(b) {
		return derValue{}, false
	}
	return derValue{tag: tag, content: b[idx : idx+l], size: idx + l}, true
}

func derChild(content []byte, tag byte) ([]byte, bool) {
	for rest := content; len(rest) > 0; {
		v, ok := derRead(rest)
		if !ok {
			return nil, false
		}
		if v.tag == tag {
			return v.content, true
		}
		rest = rest[v.size:]
	}
	return nil, false
}

func derWrap(tag byte, content []byte) []byte {
	out := []byte{tag}
	n := len(content)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	case n < 0x10000:
		out = append(out, 0x82, byte(n>>8), byte(n))
	default:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
	return append(out, content...)
}

func derInt(tag byte, v int) []byte {
	if v == 0 {
		return derWrap(tag, []byte{0})
	}
	var b []byte
	for x := v; x > 0; x >>= 8 {
		b = append([]byte{byte(x)}, b...)
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return derWrap(tag, b)
}

func scriptedKDCError(realm string, code int) []byte {
	now := time.Now().UTC()
	usec := now.Nanosecond() / 1000
	principalBody := append(derWrap(0xa0, derInt(0x02, 2)),
		derWrap(0xa1, derWrap(0x30,
			append(derWrap(0x1b, []byte("krbtgt")), derWrap(0x1b, []byte(realm))...)))...)
	principal := derWrap(0x30, principalBody)
	var fields []byte
	fields = append(fields, derWrap(0xa0, derInt(0x02, 5))...)
	fields = append(fields, derWrap(0xa1, derInt(0x02, 30))...)
	fields = append(fields, derWrap(0xa4, derWrap(0x18, []byte(now.Format("20060102150405Z"))))...)
	fields = append(fields, derWrap(0xa5, derInt(0x02, usec))...)
	fields = append(fields, derWrap(0xa6, derInt(0x02, code))...)
	fields = append(fields, derWrap(0xa9, derWrap(0x1b, []byte(realm)))...)
	fields = append(fields, derWrap(0xaa, principal)...)
	return derWrap(0x7e, derWrap(0x30, fields))
}

func (p *KDCProxy) OfferedTypes() (as, tgs [][]int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	lists := func(seen map[string]bool) (out [][]int64) {
		for msg := range seen {
			_, app, _, _ := krb.DER([]byte(msg))
			body := krb.Inside(krb.Field(krb.Inside(app, 0x30), 4), 0x30)
			var types []int64
			for b := krb.Inside(krb.Field(body, 8), 0x30); len(b) > 0; {
				tag, _, rest, ok := krb.DER(b)
				if !ok || tag != 2 {
					types = nil
					break
				}
				types = append(types, krb.Number(b))
				b = rest
			}
			out = append(out, types)
		}
		return out
	}
	return lists(p.asSeen), lists(p.tgsSeen)
}
