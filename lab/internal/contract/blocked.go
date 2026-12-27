package contract

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// This file has the stimulus of the cases that need a side that takes nothing:
// one side of a tunnel never reads, the other one floods it, and a trickle
// runs the other way. The record tells when the last byte was passed on to the
// silent side, how many there were, and what the trickle showed after that.

const (
	tcpEstablished = 1
	tcpCloseWait   = 8
)

// tcpRow is what the kernel says about one socket.
type tcpRow struct {
	state  int
	tx, rx int64 // bytes that are not acknowledged, and bytes that nobody has read
}

// tcpRows reads the sockets between two ports of this machine: the one at the
// port here, and its peer. A socket that is reset is not listed any more.
func tcpRows(here, there int) (own, peer *tcpRow, err error) {
	read := false
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if own != nil && peer != nil {
			break
		}
		text, rerr := os.ReadFile(path)
		if rerr != nil {
			continue
		}
		read = true
		for line := range strings.Lines(string(text)) {
			f := strings.Fields(line)
			if len(f) < 5 {
				continue
			}
			row := tcpRow{}
			local, remote := hexAfter(f[1]), hexAfter(f[2])
			state, serr := strconv.ParseInt(f[3], 16, 32)
			tx, rx, ok := strings.Cut(f[4], ":")
			if serr != nil || !ok {
				continue
			}
			row.state = int(state)
			row.tx, _ = strconv.ParseInt(tx, 16, 64)
			row.rx, _ = strconv.ParseInt(rx, 16, 64)
			switch {
			case local == here && remote == there:
				own = &row
			case local == there && remote == here:
				peer = &row
			}
		}
	}
	if !read {
		return nil, nil, errors.New("the kernel lists no sockets")
	}
	return own, peer, nil
}

func hexAfter(address string) int {
	_, port, _ := strings.Cut(address, ":")
	n, err := strconv.ParseInt(port, 16, 32)
	if err != nil {
		return -1
	}
	return int(n)
}

// tunnelEnd is one of the two programs at the ends of a tunnel.
type tunnelEnd struct {
	conn net.Conn
	br   *bufio.Reader
}

func (e *tunnelEnd) closeWrite() error {
	c, ok := e.conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("the connection cannot end its sending")
	}
	return c.CloseWrite()
}

// tunnelRig opens tunnels through a proxy and hands out both ends of each. The
// upstream proxy is its own. It refuses targets that nobody asked for.
type tunnelRig struct {
	p      *env.Proxy
	srv    *ptServer
	quit   chan struct{}
	mu     sync.Mutex
	wanted map[string]chan *tunnelEnd
	tokens []string
}

// tunnel is an open tunnel with a program of the case at each end.
type tunnel struct {
	target      string
	clientAddr  string
	opened      time.Time // the commit came before this
	client, far *tunnelEnd
}

func newTunnelRig() (*tunnelRig, error) {
	r := &tunnelRig{quit: make(chan struct{}), wanted: map[string]chan *tunnelEnd{}}
	var err error
	r.srv, err = ptStartServer(nil, r.answer)
	return r, err
}

func (r *tunnelRig) close() {
	close(r.quit)
	if r.p != nil {
		_ = r.p.Stop()
	}
	r.srv.Close()
}

func (r *tunnelRig) answer(pc *ptConn) {
	br := bufio.NewReader(pc.conn)
	req, err := ReadRequest(br, true)
	if err != nil {
		pc.srv.AddErr("read CONNECT: %v", err)
		return
	}
	if req.Method != "CONNECT" {
		pc.srv.AddErr("method %q, want CONNECT", req.Method)
		return
	}
	r.mu.Lock()
	if token := ptExtractNegotiateToken(req.Joined("Proxy-Authorization")); token != "" {
		r.tokens = append(r.tokens, token)
	}
	var wanted chan *tunnelEnd
	for target, ch := range r.wanted {
		if ptSameTarget(req.Target, target) {
			wanted = ch
		}
	}
	r.mu.Unlock()
	if wanted == nil {
		_, _ = io.WriteString(pc.conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny")
		return
	}
	if _, err := io.WriteString(pc.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		pc.srv.AddErr("write 200: %v", err)
		return
	}
	select {
	case wanted <- &tunnelEnd{conn: pc.raw, br: br}:
	default:
		pc.srv.AddErr("a second CONNECT for %s", req.Target)
	}
	<-r.quit
}

func (r *tunnelRig) open(ctx context.Context, target string, extra ...string) (*tunnel, error) {
	conn, err := ptDialProxy(ctx, r.p.Addr)
	if err != nil {
		return nil, fmt.Errorf("dial proxy: %w", err)
	}
	return r.openOn(conn, target, extra...)
}

// openOn opens a tunnel for a client that is connected already.
func (r *tunnelRig) openOn(conn net.Conn, target string, extra ...string) (*tunnel, error) {
	ch := make(chan *tunnelEnd, 1)
	r.mu.Lock()
	r.wanted[target] = ch
	r.mu.Unlock()
	resp, br, err := ptOpenTunnel(conn, target, extra...)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != 200 {
		_ = conn.Close()
		return nil, fmt.Errorf("CONNECT %s: want 200, got %d", target, resp.StatusCode)
	}
	t := &tunnel{target: target, clientAddr: conn.LocalAddr().String(), opened: time.Now(), client: &tunnelEnd{conn, br}}
	select {
	case t.far = <-ch:
		return t, nil
	case <-time.After(3 * time.Second):
		_ = conn.Close()
		return nil, fmt.Errorf("CONNECT %s: the client got a 200, but the upstream proxy got no CONNECT", target)
	}
}

const (
	trickleEvery = 100 * time.Millisecond
	// mostHeld is 16 MiB, which spec/DIFFERENCES.md allows a proxy to hold, and
	// 12 MiB for the kernel's buffers. More breaks TUNNEL-13.
	mostHeld = 28 << 20
)

// trickled is one chunk of the trickle. The proxy got it between the two times
// or later.
type trickled struct{ before, after time.Time }

// blockedTunnel is a tunnel with a taker that takes nothing and a giver that
// floods it.
type blockedTunnel struct {
	name         string
	taker, giver *tunnelEnd
	here, there  int // the ports of the taker and of the proxy's connection to it
	buffered     int64

	flood chan error // nil when the giver could not write any more
	given int64      // valid after the flood
	reply *ptReadStream

	passed    int64     // bytes of the tunnel that the proxy has passed on to the taker
	unacked   int64     // of these, what its TCP waits for
	moved     time.Time // the last one was passed on after this
	still     time.Time // and before this
	sampled   time.Time // the last sample began
	looked    time.Time // and ended
	trickle   []trickled
	quiet     bool // no further trickle
	takerEnd  time.Time
	takerFIN  bool
	takerGone bool
}

func trickleText(i int) []byte { return fmt.Appendf(nil, "R%06d ", i) }

// block starts the flood. The taker keeps the buffer that the kernel gave it:
// with a small one its window would open again too slowly for the case that lets
// it read in the end.
func block(name string, opened time.Time, taker, giver *tunnelEnd) (*blockedTunnel, error) {
	here, ok1 := taker.conn.LocalAddr().(*net.TCPAddr)
	there, ok2 := taker.conn.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return nil, notMeasured("%s: the silent side is no TCP connection", name)
	}
	b := &blockedTunnel{
		name: name, taker: taker, giver: giver, here: here.Port, there: there.Port, buffered: int64(taker.br.Buffered()),
		flood: make(chan error, 1), reply: ptStartStream(giver.br), passed: -1, moved: opened, still: opened, sampled: opened,
	}
	go func() {
		chunk := bytes.Repeat([]byte(ptMarkerDown+" "), 1000)
		for {
			_ = giver.conn.SetWriteDeadline(time.Now().Add(700 * time.Millisecond))
			n, err := giver.conn.Write(chunk)
			b.given += int64(n)
			switch {
			case n == 0 && isRuleTimeout(err), b.given > mostHeld+64<<20:
				err = nil // everything on the way is full, or there is no bound
			case err == nil || isRuleTimeout(err):
				continue
			}
			_ = giver.conn.SetWriteDeadline(time.Time{})
			b.flood <- err
			return
		}
	}()
	return b, nil
}

// look takes one sample, and sends the trickle when it is due.
func (b *blockedTunnel) look() error {
	before := time.Now()
	own, peer, err := tcpRows(b.here, b.there)
	if err != nil {
		return notMeasured("%s: %w", b.name, err)
	}
	b.looked = time.Now()
	switch {
	case own == nil || own.state != tcpEstablished && own.state != tcpCloseWait:
		b.takerGone, b.takerEnd = true, b.looked
		return nil
	case own.state == tcpCloseWait:
		b.takerFIN, b.takerGone, b.takerEnd = true, true, b.looked
		return nil
	}
	if peer != nil {
		if passed := own.rx + peer.tx + b.buffered; passed != b.passed {
			b.passed, b.moved, b.still = passed, b.sampled, b.looked
		}
		b.sampled, b.unacked = before, peer.tx
	}
	if n := len(b.trickle); !b.quiet && (n == 0 || before.Sub(b.trickle[n-1].before) >= trickleEvery) {
		sent := trickled{before: time.Now()}
		_ = b.taker.conn.SetWriteDeadline(sent.before.Add(200 * time.Millisecond))
		_, err := b.taker.conn.Write(trickleText(n))
		sent.after = time.Now()
		switch {
		case err == nil:
			b.trickle = append(b.trickle, sent)
		case isRuleTimeout(err):
			return notMeasured("%s: the trickle found no room", b.name)
		default: // the next sample sees the end
		}
	}
	return nil
}

// watch looks until the case has seen enough.
func (b *blockedTunnel) watch(ctx context.Context, enough func() bool) error {
	limit := time.Now().Add(30 * time.Second)
	for {
		if err := b.look(); err != nil {
			return err
		}
		if b.takerGone || enough() {
			return nil
		}
		if ctx.Err() != nil || time.Now().After(limit) {
			return notMeasured("%s: the bytes passed on did not come to rest", b.name)
		}
		time.Sleep(40 * time.Millisecond) // the kernel's list is slow to read
	}
}

// full reports whether the flood filled everything on its way, so that the
// proxy holds bytes for the taker. An error says why not.
func (b *blockedTunnel) full() error {
	select {
	case err := <-b.flood:
		b.flood <- err
		switch held := b.given - b.passed; {
		case held > mostHeld:
			return fmt.Errorf("%s: the proxy took %d bytes that found no room, without a bound", b.name, held)
		case err != nil:
			return notMeasured("%s: the tunnel ended before the flood had filled everything: %w", b.name, err)
		case held <= 0:
			return notMeasured("%s: the proxy held nothing", b.name)
		}
		return nil
	case <-time.After(2 * time.Second):
		return notMeasured("%s: the flood still ran", b.name)
	}
}

// arrived returns how many chunks of the trickle came through.
func (b *blockedTunnel) arrived() (int, error) {
	data, _, _ := b.reply.Snapshot()
	size := len(trickleText(0))
	var want []byte
	for i := range len(b.trickle) {
		want = append(want, trickleText(i)...)
	}
	if !bytes.HasPrefix(want, data) {
		return 0, fmt.Errorf("%s: the other direction brought %s, which nobody sent", b.name, rawSnippet(data, 64))
	}
	return len(data) / size, nil
}

// judgeCut checks that the tunnel lived until T after the last byte for the
// taker, and no longer (TUNNEL-16). The trickle shows it, because nothing is
// passed on after the cut.
func (b *blockedTunnel) judgeCut(T time.Duration) error {
	early, late := b.moved.Add(T-ptTol), b.still.Add(T+ptTol)
	n, err := b.arrived()
	if err != nil {
		return err
	}
	if b.takerGone && b.takerEnd.Before(early) {
		return fmt.Errorf("%s: it was reset %s after its last byte, with T=%s", b.name, b.takerEnd.Sub(b.moved).Round(time.Millisecond), T)
	}
	if n < len(b.trickle) && b.trickle[n].after.Before(early) {
		return fmt.Errorf("%s: the tunnel was cut early: chunk %d of the trickle, sent %s after the last byte for the silent side, never arrived, with T=%s",
			b.name, n, b.trickle[n].after.Sub(b.moved).Round(time.Millisecond), T)
	}
	if n > 0 && b.trickle[n-1].before.After(late) {
		return fmt.Errorf("%s: the tunnel still passed bytes on %s after the last byte for the silent side, with T=%s",
			b.name, b.trickle[n-1].before.Sub(b.still).Round(time.Millisecond), T)
	}
	return nil
}

// judgeTakerReset checks the end of the silent side. Its TCP cannot acknowledge
// everything, so a safe reset comes at T + F.
func (b *blockedTunnel) judgeTakerReset(T time.Duration) error {
	switch {
	case !b.takerGone:
		return fmt.Errorf("%s: the silent side was not reset within T+F+1s after its last byte", b.name)
	case b.takerFIN:
		return fmt.Errorf("%s: the silent side saw an ordinary end instead of a reset", b.name)
	case b.unacked > 0 && b.takerEnd.Before(b.moved.Add(T+ptF-ptTol)):
		return fmt.Errorf("%s: the silent side was reset %s after its last byte, before T+F, and %d bytes were not acknowledged",
			b.name, b.takerEnd.Sub(b.moved).Round(time.Millisecond), b.unacked)
	case b.takerEnd.After(b.still.Add(T + ptF + ptTol)):
		return fmt.Errorf("%s: the silent side was reset %s after its last byte, want T+F+1s at the latest", b.name, b.takerEnd.Sub(b.still).Round(time.Millisecond))
	}
	return nil
}

// judgeGiverReset checks the end of the side that reads.
func (b *blockedTunnel) judgeGiverReset(T time.Duration) error {
	latest := b.still.Add(T + ptF + ptTol)
	_, err, at, timedOut := b.reply.Wait(max(time.Until(latest.Add(ptTol)), 0))
	switch {
	case timedOut:
		return fmt.Errorf("%s: the side that reads was not reset within T+F+1s", b.name)
	case errors.Is(err, io.EOF):
		return fmt.Errorf("%s: the side that reads saw an ordinary end instead of a reset", b.name)
	case !ptIsReset(err):
		return fmt.Errorf("%s: the side that reads ended with %w, want a reset", b.name, err)
	case at.Before(b.moved.Add(T - ptTol)):
		return fmt.Errorf("%s: the side that reads was reset %s after the last progress of the silent one, with T=%s", b.name, at.Sub(b.moved).Round(time.Millisecond), T)
	case at.After(latest):
		return fmt.Errorf("%s: the side that reads was reset %s after the last byte for the silent one, want T+F+1s at the latest", b.name, at.Sub(b.still).Round(time.Millisecond))
	}
	return nil
}

// over is enough for a case that wants to see both ends.
func (b *blockedTunnel) over(T time.Duration) func() bool {
	return func() bool { return b.looked.After(b.still.Add(T + ptF + ptTol + 300*time.Millisecond)) }
}

// bytesReceived is what the TCP of a connection has ever acknowledged, in the
// field tcpi_bytes_received. It is right after a reset too.
func bytesReceived(conn net.Conn) (int64, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return 0, notMeasured("the connection does not show its socket")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, notMeasured("socket: %w", err)
	}
	var info [256]byte
	size := uint32(len(info))
	var errno syscall.Errno
	err = raw.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_INFO,
			uintptr(unsafe.Pointer(&info[0])), uintptr(unsafe.Pointer(&size)), 0)
	})
	const at = 128
	if err != nil || errno != 0 || size < at+8 {
		return 0, notMeasured("TCP_INFO: %w, %w, %d bytes", err, errno, size)
	}
	return int64(binary.NativeEndian.Uint64(info[at:])), nil
}

// abortWhileHeld aborts the giver when the proxy holds bytes for the taker, and
// says when that was. T is too long to matter.
func (b *blockedTunnel) abortWhileHeld(ctx context.Context) (time.Time, error) {
	const rest = time.Second
	if err := b.watch(ctx, func() bool { return b.looked.After(b.still.Add(rest)) }); err != nil {
		return time.Time{}, err
	}
	if b.takerGone {
		return time.Time{}, fmt.Errorf("%s: its connection ended before the abort", b.name)
	}
	if err := b.full(); err != nil {
		return time.Time{}, err
	}
	b.quiet = true // a failed write to the giver would show the abort to the proxy
	at := time.Now()
	closeRuleReset(b.giver.conn)
	return at, nil
}

// abortedWhileHeld is the part of FEAT-RULE-40 about a proxy that holds bytes
// when a side aborts. With room, the living side gets them before its reset.
// Without room it is reset when F is over.
func abortedWhileHeld(ctx context.Context, cc *CaseContext, side string, room bool) error {
	return runBlocked(ctx, cc, side, 60*time.Second, func(b *blockedTunnel) error {
		at, err := b.abortWhileHeld(ctx)
		if err != nil {
			return err
		}
		passed, last := b.passed, at.Add(ptF+ptTol)
		if !room {
			b.still = at
			if err := b.watch(ctx, func() bool { return b.looked.After(last.Add(300 * time.Millisecond)) }); err != nil {
				return err
			}
			switch {
			case !b.takerGone || b.takerEnd.After(last):
				return fmt.Errorf("%s: it was not reset within F+1s after the other side aborted", b.name)
			case b.takerFIN:
				return fmt.Errorf("%s: it saw an ordinary end after the other side aborted", b.name)
			case b.unacked > 0 && b.takerEnd.Before(at.Add(ptF-ptTol)):
				return fmt.Errorf("%s: it was reset %s after the abort, before F was over, and %d bytes were not acknowledged",
					b.name, b.takerEnd.Sub(at).Round(time.Millisecond), b.unacked)
			}
			return nil
		}
		own, _, err := tcpRows(b.here, b.there)
		before, err2 := bytesReceived(b.taker.conn)
		if err := errors.Join(err, err2); err != nil || own == nil {
			return notMeasured("%s: its socket after the abort: %w", b.name, err)
		}
		// Head is what came before the tunnel, or is read already.
		head := before - own.rx - b.buffered
		got, err, _, timedOut := ptStartStream(b.taker.br).Wait(time.Until(last))
		switch {
		case timedOut:
			return fmt.Errorf("%s: it was not reset within F+1s after the other side aborted", b.name)
		case errors.Is(err, io.EOF):
			return fmt.Errorf("%s: it saw an ordinary end after the other side aborted", b.name)
		case int64(len(got)) > passed:
			return nil
		}
		// Its TCP may have thrown bytes away, so its counter decides.
		all, err := bytesReceived(b.taker.conn)
		if err != nil {
			return err
		}
		if all-head <= passed {
			return fmt.Errorf("%s: it got %d bytes after the other side aborted, and all of them had been passed on before: the proxy dropped what it held, or reset too early", b.name, all-head)
		}
		return notMeasured("%s: its TCP got %d bytes, but the program could read only %d", b.name, all-head, len(got))
	})
}

const blockedT = 3 * time.Second

func runBlocked(ctx context.Context, cc *CaseContext, side string, T time.Duration, judge func(*blockedTunnel) error) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	rig, err := newTunnelRig()
	if err != nil {
		return err
	}
	defer rig.close()
	rig.p, err = cc.startProxy(ctx, k, rig.srv.Addr(), nil, "-connect-ports", "443", "-idle-timeout", T.String())
	if err != nil {
		return err
	}
	t, err := rig.open(ctx, "example.com:443")
	if err != nil {
		return err
	}
	defer t.client.conn.Close()
	taker, giver := t.client, t.far
	if side == "far" {
		taker, giver = t.far, t.client
	}
	b, err := block("silent "+side, t.opened, taker, giver)
	if err != nil {
		return err
	}
	if err := judge(b); err != nil {
		return err
	}
	return rig.srv.verdict()
}

// runPtRuleTunnel16Blocked is FEAT-RULE-41 for a write that finds no room: the
// clock of that write ends the tunnel at T, while the other direction goes on.
func runPtRuleTunnel16Blocked(ctx context.Context, cc *CaseContext) error {
	runs := map[string]func() error{}
	for _, side := range []string{"client", "far"} {
		runs[side] = func() error {
			return runBlocked(ctx, cc, side, blockedT, func(b *blockedTunnel) error {
				if err := b.watch(ctx, b.over(blockedT)); err != nil {
					return err
				}
				// An early cut can come before the flood has filled everything, so
				// the cut is judged first.
				if err := b.judgeCut(blockedT); err != nil {
					return err
				}
				if err := b.full(); err != nil {
					return err
				}
				return errors.Join(b.judgeTakerReset(blockedT), b.judgeGiverReset(blockedT))
			})
		}
	}
	return together(runs)
}

// runPtRuleTunnel16Discard is FEAT-RULE-41 for the bytes that found no room at
// T: the silent side starts to read after T, and gets what was passed on
// before and no more.
func runPtRuleTunnel16Discard(ctx context.Context, cc *CaseContext) error {
	return runBlocked(ctx, cc, "client", blockedT, func(b *blockedTunnel) error {
		const room = blockedT + ptTol + 200*time.Millisecond
		if err := b.watch(ctx, func() bool { return b.looked.After(b.still.Add(room)) }); err != nil {
			return err
		}
		if err := b.judgeCut(blockedT); err != nil {
			return err
		}
		if err := b.full(); err != nil {
			return err
		}
		if b.takerGone {
			return b.judgeTakerReset(blockedT)
		}
		if time.Now().After(b.moved.Add(blockedT + ptF - 2*ptTol)) {
			return notMeasured("room came too late to show anything")
		}
		passed := b.passed
		got, err, at, timedOut := ptStartStream(b.taker.br).Wait(time.Until(b.still.Add(blockedT + ptF + 2*ptTol)))
		switch {
		case int64(len(got)) > passed:
			return fmt.Errorf("room that came after T brought %d bytes, but only %d were passed on before T", len(got), passed)
		case timedOut:
			return fmt.Errorf("the client was not reset within T+F+1s; it got %d of %d bytes", len(got), passed)
		case errors.Is(err, io.EOF):
			return fmt.Errorf("the client saw an ordinary end instead of a reset after T and %d bytes", len(got))
		case !ptIsReset(err):
			return fmt.Errorf("the client ended with %w, want a reset", err)
		case at.After(b.still.Add(blockedT + ptF + ptTol)):
			return fmt.Errorf("the client was reset %s after its last byte, want T+F+1s at the latest", at.Sub(b.still).Round(time.Millisecond))
		case int64(len(got)) < passed:
			return notMeasured("the client read %d of %d bytes that were passed on", len(got), passed)
		}
		return nil
	})
}
