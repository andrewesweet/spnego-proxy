package proxy

import (
	"context"
	"log/slog"
	"net"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// tunnelLoop carries the open tunnels between plain TCP sockets. One goroutine
// serves all of them, so a silent tunnel costs its sockets and one record, and
// no stack. The sockets never block it: it asks epoll which of them are ready,
// moves what it can and goes on with the next one.
//
// The loop decides nothing about the end of a tunnel. It calls the same
// ended, cut and drain as the goroutines that carry every other tunnel.
//
// Go's poller watches the epoll set itself. So a loop without work is a parked
// goroutine and holds no thread.
type tunnelLoop struct {
	ep   int
	file *os.File // ep; its read deadline is the loop's only timer
	raw  syscall.RawConn

	mu       sync.Mutex
	slots    []*tunnel // epoll events name a tunnel by its place here
	free     []int32
	joined   []*tunnel                    // the loop has not seen them yet
	forces   map[context.Context]struct{} // contexts that forced watches
	forced   []context.Context            // those that are done
	deadline time.Time                    // when the loop wakes up at the latest, or zero

	// The rest belongs to the loop's goroutine.
	events   [128]syscall.EpollEvent
	batch    [128]*tunnel
	idle     []*idleList
	watched  []*tunnel   // see tunnelClock.watches
	tick     time.Time   // the next look at watched, or zero if there is none
	setups   idleList    // the tunnels that are not open yet, in no order
	setupsBy time.Time   // when the first of them may be over its limit, or zero
	relays   []*idleList // the clients with requests, by the end of their present wait
	buf      *[]byte     // a spare from copyBufPool
	answer   []byte      // space for an answer
	waiting  loopWait
}

// loopTunnel is what the loop keeps for a tunnel.
type loopTunnel struct {
	slot       int32
	fds        [2]int32 // client, server
	watched    bool
	left       bool
	done       func()
	list       *idleList
	prev, next *tunnel    // in list
	setup      *loopSetup // nil once the tunnel is open
	relay      *loopRelay // set for a client with requests, which has no tunnel
}

// loopHalf is what the loop keeps for one direction.
type loopHalf struct {
	*transfer               // nil if the direction holds nothing
	readable, writable bool // the last call did not say otherwise
	ending             bool // a short read does not mean that nothing is left
	wantsRoom          bool // epoll reports room at the destination
	bulk, noPipe       bool // the last read filled the buffer; splicing failed
	blocked            bool // the destination took nothing; counted in watches
	writing            bool // the direction ended because of its destination
}

// transfer is what a direction has read and not written yet, in memory or in a
// pipe. Most open tunnels are idle, so it exists only as long as that lasts.
type transfer struct {
	held         []byte
	buf          *[]byte // holds held, if it came from copyBufPool
	uncounted    int     // bytes at the start of held that are not tunnel data
	pipe         splicePipe
	piped        int       // bytes in pipe
	blockedUntil time.Time // or zero if there is no limit
}

var transferPool = sync.Pool{New: func() any { return new(transfer) }}

func (h *loopHalf) holds() bool { return h.transfer != nil }

// hold has the direction hold p, of which the first bytes are not tunnel data.
func (h *loopHalf) hold(p []byte, uncounted int) {
	if len(p) > 0 {
		h.transfer = transferPool.Get().(*transfer)
		h.held, h.uncounted = p, uncounted
	}
}

// moved ends a transfer whose bytes are gone.
func (h *loopHalf) moved() {
	*h.transfer = transfer{}
	transferPool.Put(h.transfer)
	h.transfer = nil
}

// idleList holds the tunnels with one idle timeout, the longest silent first.
type idleList struct {
	timeout    time.Duration
	head, tail *tunnel
}

func (li *idleList) remove(t *tunnel) {
	if t.loop.prev != nil {
		t.loop.prev.loop.next = t.loop.next
	} else {
		li.head = t.loop.next
	}
	if t.loop.next != nil {
		t.loop.next.loop.prev = t.loop.prev
	} else {
		li.tail = t.loop.prev
	}
	t.loop.prev, t.loop.next = nil, nil
}

func (li *idleList) push(t *tunnel) {
	t.loop.prev = li.tail
	if li.tail != nil {
		li.tail.loop.next = t
	} else {
		li.head = t
	}
	li.tail = t
}

const (
	epollIn     = syscall.EPOLLIN | syscall.EPOLLPRI | syscall.EPOLLRDHUP
	epollGone   = syscall.EPOLLERR | syscall.EPOLLHUP
	epollEdge   = 1 << 31 // EPOLLET; the constant in syscall is negative
	loopRounds  = 4       // transfers for one direction before the others get their turn
	loopWakeNow = 1       // Unix time of a deadline that has passed
)

var tunnelLoops struct {
	once sync.Once
	log  *closingLog
	all  []*tunnelLoop
	next atomic.Uint32
}

// startTunnelLoops makes a loop for each processor that Go may use, now or later.
func startTunnelLoops() {
	tunnelLoops.log = newClosingLog()
	tunnelLoops.all = newTunnelLoops(max(runtime.GOMAXPROCS(0), int(processorLimit.Load())))
	for _, l := range tunnelLoops.all {
		go l.run()
	}
}

// newTunnelLoops makes n loops, or fewer if the system refuses. The number stays
// for as long as the process runs, also if Go may use other processors later.
func newTunnelLoops(n int) []*tunnelLoop {
	var loops []*tunnelLoop
	for range n {
		l, err := newTunnelLoop()
		if err != nil {
			slog.Debug("no event loop for tunnels", "error", err)
			break
		}
		l.waiting.never = n > 1
		loops = append(loops, l)
	}
	return loops
}

func haveTunnelLoops() bool {
	tunnelLoops.once.Do(startTunnelLoops)
	return len(tunnelLoops.all) > 0
}

func nextTunnelLoop() *tunnelLoop {
	return tunnelLoops.all[int(tunnelLoops.next.Add(1))%len(tunnelLoops.all)]
}

func newTunnelLoop() (*tunnelLoop, error) {
	ep, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return nil, os.NewSyscallError("epoll_create1", err)
	}
	// Only a descriptor in this mode is given to Go's poller.
	if err := syscall.SetNonblock(ep, true); err != nil {
		_ = syscall.Close(ep)
		return nil, os.NewSyscallError("fcntl", err)
	}
	l := &tunnelLoop{ep: ep, file: os.NewFile(uintptr(ep), "epoll"), forces: map[context.Context]struct{}{}}
	if err := l.file.SetReadDeadline(time.Time{}); err != nil {
		_ = l.file.Close()
		return nil, err
	}
	if l.raw, err = l.file.SyscallConn(); err != nil {
		_ = l.file.Close()
		return nil, err
	}
	return l, nil
}

// joinLoop hands t to a loop, which calls done after the tunnel's log line. It
// reports false if the tunnel needs goroutines of its own.
func (t *tunnel) joinLoop(done func()) bool {
	if t.loop.relay != nil {
		t.joinRelay(done)
		return true
	}
	var conns [2]*net.TCPConn
	for side := range conns {
		var ok bool
		if conns[side], ok = t.halves[side].src.(*net.TCPConn); !ok {
			return false
		}
	}
	if !haveTunnelLoops() {
		return false
	}
	client, err := takeSocket(conns[0])
	if err != nil {
		return false
	}
	server, err := takeSocket(conns[1])
	if err != nil {
		_ = client.Close()
		return false
	}
	if !nextTunnelLoop().join(t, client, server, done) {
		_, _ = client.Close(), server.Close()
		return false
	}
	return true
}

func (l *tunnelLoop) join(t *tunnel, client, server *loopSocket, done func()) bool {
	fds := [2]int32{client.number(), server.number()}
	// The loop looks up each event under this lock, so it cannot touch the
	// tunnel before it is complete.
	l.mu.Lock()
	defer l.mu.Unlock()
	t.loop = loopTunnel{slot: l.takeSlot(t), fds: fds, done: done}
	for side := range fds {
		if err := l.control(syscall.EPOLL_CTL_ADD, t, side, epollIn); err != nil {
			if side == 1 {
				_ = syscall.EpollCtl(l.ep, syscall.EPOLL_CTL_DEL, client.fd, nil)
			}
			l.freeSlot(t)
			return false
		}
	}
	_, _ = t.halves[0].src.Close(), t.halves[1].src.Close()
	t.halves[0].src, t.halves[1].dst = client, client
	t.halves[1].src, t.halves[0].dst = server, server
	for i := range t.halves {
		h := &t.halves[i]
		if debugLogging() {
			slog.Debug("forward start", "from", h.src.RemoteAddr(), "to", h.dst.RemoteAddr())
		}
		h.hold(append(h.agreement, takeBuffered(h.reader)...), len(h.agreement))
		if r, ok := h.reader.(*headReader); ok {
			r.release()
		}
		h.halfStart = nil
		h.writable = true
		// Most often the socket takes all of it now, and the loop has nothing
		// to do. It meets an error again.
		if h.holds() {
			if n, errno := socketWrite(uintptr(fds[1-i]), h.held); errno == 0 && h.wrote(n) {
				t.clock.touch()
			}
		}
	}
	l.joined = append(l.joined, t)
	l.watchForce(t.force)
	if t.halves[0].holds() || t.halves[1].holds() {
		l.wakeBy(time.Unix(loopWakeNow, 0))
	} else if t.clock.timeout > 0 {
		l.wakeBy(time.Now().Add(t.clock.timeout))
	}
	return true
}

// takeSlot gives t a place in slots. The caller holds mu, here and in the next
// two.
func (l *tunnelLoop) takeSlot(t *tunnel) int32 {
	if n := len(l.free); n > 0 {
		slot := l.free[n-1]
		l.free, l.slots[slot] = l.free[:n-1], t
		return slot
	}
	l.slots = append(l.slots, t)
	return int32(len(l.slots) - 1) //nolint:gosec // limited by the number of descriptors
}

func (l *tunnelLoop) freeSlot(t *tunnel) {
	l.slots[t.loop.slot] = nil
	l.free = append(l.free, t.loop.slot)
}

// watchForce has force called when ctx is done.
func (l *tunnelLoop) watchForce(ctx context.Context) {
	if ctx == nil || ctx.Done() == nil {
		return
	}
	if _, known := l.forces[ctx]; !known {
		l.forces[ctx] = struct{}{}
		context.AfterFunc(ctx, func() { l.force(ctx) })
	}
}

// takeBuffered returns the bytes that r holds.
func takeBuffered(r tunnelReader) []byte {
	if r == nil || r.Buffered() == 0 {
		return nil
	}
	var all []byte
	for r.Buffered() > 0 {
		p := make([]byte, r.Buffered())
		n, err := r.Read(p)
		all = append(all, p[:n]...)
		if err != nil {
			break // the socket reports it again
		}
	}
	return all
}

// wakeBy makes the loop look at its clocks at the given time or earlier. The
// caller holds mu.
func (l *tunnelLoop) wakeBy(at time.Time) {
	if l.deadline.IsZero() || at.Before(l.deadline) {
		l.deadline = at
		_ = l.file.SetReadDeadline(at)
	}
}

// force ends the tunnels of ctx, at the end of the time for a shutdown.
func (l *tunnelLoop) force(ctx context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.forces, ctx)
	l.forced = append(l.forced, ctx)
	l.wakeBy(time.Unix(loopWakeNow, 0))
}

func (l *tunnelLoop) control(op int, t *tunnel, side int, events uint32) error {
	// Only the loop reads these two fields, so they can hold any number.
	ev := syscall.EpollEvent{Events: events | epollEdge, Fd: t.loop.slot, Pad: int32(side)} //nolint:gosec // 0 or 1
	return os.NewSyscallError("epoll_ctl", syscall.EpollCtl(l.ep, op, int(t.loop.fds[side]), &ev))
}

// run serves until the end of the process.
func (l *tunnelLoop) run() {
	for {
		// One call lasts until the deadline. Go's poller keeps an event that
		// arrives while turn is at work, so turn is called again for it.
		err := l.raw.Read(l.turn)
		if err != nil && !isTimeoutError(err) {
			slog.Error("event loop for tunnels failed", "error", err)
			return
		}
		l.clocks()
	}
}

// turn serves the sockets that are ready. It always wants to be called again.
func (l *tunnelLoop) turn(uintptr) bool {
	var wait bool
	for begun := (time.Time{}); ; {
		n := l.poll(wait)
		l.mu.Lock()
		joined := l.takeJoined()
		for i := range n {
			l.batch[i] = l.slots[l.events[i].Fd]
		}
		l.mu.Unlock()
		l.admit(joined)
		for i := range n {
			t := l.batch[i]
			l.batch[i] = nil
			if t == nil || t.loop.left {
				continue
			}
			side, events := int(l.events[i].Pad), l.events[i].Events
			if events&(epollIn|epollGone) != 0 {
				h := &t.halves[side]
				h.readable = true
				h.ending = h.ending || events&^(syscall.EPOLLIN|syscall.EPOLLOUT) != 0
			}
			if events&(syscall.EPOLLOUT|epollGone) != 0 {
				t.halves[1-side].writable = true
			}
			if t.loop.setup != nil {
				l.waiting.useful = false
				l.setUp(t, side, events)
				continue
			}
			if t.loop.relay != nil {
				l.waiting.useful = true
				l.serveRelay(t)
				continue
			}
			l.waiting.useful = false
			l.advance(t)
		}
		l.arm()
		if n < len(l.events) {
			if wait = l.waiting.next(wait, n, &begun); !wait {
				return false
			}
			continue
		}
		// With a full batch each time, this goes on without Go's poller, which
		// would report the deadline.
		if l.due() {
			l.clocks()
		}
	}
}

// due reports whether the deadline has passed.
func (l *tunnelLoop) due() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.deadline.IsZero() && !time.Now().Before(l.deadline)
}

func (l *tunnelLoop) poll(wait bool) int {
	if wait {
		return l.waiting.poll(l.ep, l.events[:])
	}
	for {
		n, _, errno := syscall.RawSyscall6(syscall.SYS_EPOLL_PWAIT, uintptr(l.ep),
			uintptr(unsafe.Pointer(&l.events[0])), uintptr(len(l.events)), 0, 0, 0) //nolint:gosec // l outlives the call
		if errno == 0 {
			return int(n)
		}
		if errno != syscall.EINTR {
			return 0
		}
	}
}

func (l *tunnelLoop) takeJoined() []*tunnel {
	joined := l.joined
	l.joined = nil
	return joined
}

func (l *tunnelLoop) admit(joined []*tunnel) {
	for _, t := range joined {
		if u := t.loop.setup; u != nil {
			l.setups.push(t)
			l.setupsBy = earlier(l.setupsBy, u.by)
			continue
		}
		if r := t.loop.relay; r != nil {
			l.await(t, r.since, r.s.cfg.ReadTimeout)
			continue
		}
		if timeout := t.clock.timeout; timeout > 0 {
			t.loop.list = l.idleListFor(timeout)
			t.loop.list.push(t)
		}
		if t.halves[0].holds() || t.halves[1].holds() {
			l.advance(t)
		}
	}
}

// idleListFor returns the list for a timeout. A process has one setting, so
// there is one list, except in tests.
func (l *tunnelLoop) idleListFor(timeout time.Duration) *idleList {
	for _, li := range l.idle {
		if li.timeout == timeout {
			return li
		}
	}
	li := &idleList{timeout: timeout}
	l.idle = append(l.idle, li)
	return li
}

// arm sets the deadline for the clocks. An earlier one stays: it costs one
// look, and setting it anew for each byte would cost more.
func (l *tunnelLoop) arm() {
	next := earlier(l.tick, l.setupsBy)
	for _, li := range l.idle {
		if li.head == nil {
			continue
		}
		if at := time.Now().Add(li.head.clock.remaining()); next.IsZero() || at.Before(next) {
			next = at
		}
	}
	for _, li := range l.relays {
		if li.head != nil {
			next = earlier(next, li.head.loop.relay.by)
		}
	}
	if next.IsZero() {
		return
	}
	l.mu.Lock()
	l.wakeBy(next)
	l.mu.Unlock()
}

// clocks runs when the deadline has passed.
func (l *tunnelLoop) clocks() {
	l.mu.Lock()
	l.deadline = time.Time{}
	_ = l.file.SetReadDeadline(time.Time{})
	joined, forced := l.takeJoined(), l.forced
	l.forced = nil
	var cut []*tunnel
	if len(forced) > 0 {
		for _, t := range l.slots {
			if t == nil {
				continue
			}
			if slices.ContainsFunc(forced, func(ctx context.Context) bool {
				return t.force == ctx || t.loop.setup.waitsUnder(ctx) || t.loop.relay.waitsUnder(ctx)
			}) {
				cut = append(cut, t)
			}
		}
	}
	l.mu.Unlock()
	l.admit(joined)
	for _, t := range cut {
		if t.loop.setup != nil {
			l.abandon(t)
		} else if t.loop.relay != nil {
			l.endRelay(t)
		} else if !t.loop.left {
			t.cut("shutdown")
			for i := range t.halves {
				t.reset(i)
			}
			l.advance(t)
		}
	}
	for _, li := range l.idle {
		for t := li.head; t != nil && t.clock.idle(); t = li.head {
			l.idled(t)
		}
	}
	l.expireRelays()
	if !l.setupsBy.IsZero() && !time.Now().Before(l.setupsBy) {
		l.expire(time.Now())
	}
	if !l.tick.IsZero() && !time.Now().Before(l.tick) {
		l.look()
	}
	l.arm()
}

// idled ends a tunnel that made no progress for its whole idle timeout, unless
// one last try moves something. A direction that waits for room has the write
// clock instead, which started later.
func (l *tunnelLoop) idled(t *tunnel) {
	if t.reason == "" {
		for i := range t.halves {
			t.halves[i].readable, t.halves[i].writable = true, true
		}
		l.advance(t)
		if !t.clock.idle() {
			return
		}
	}
	if t.loop.left {
		return
	}
	// The end has begun or begins now, and the idle clock has no part in it.
	t.loop.list.remove(t)
	t.loop.list = nil
	if t.reason != "" {
		return
	}
	i, err := 0, error(os.ErrDeadlineExceeded)
	if t.finished[0] {
		i = 1
	}
	for j := range t.halves {
		if !t.finished[j] && !t.halves[j].holds() {
			i, err = j, errTunnelIdle
		}
	}
	l.finish(t, i, err)
	l.advance(t)
}

// look does for the watched tunnels what the coordinator of a tunnel with
// goroutines does at each tick.
func (l *tunnelLoop) look() {
	l.tick = time.Time{}
	watched := l.watched
	l.watched = nil
	now := time.Now()
	for _, t := range watched {
		t.loop.watched = false
		if t.loop.left || t.clock.watches.Load() == 0 {
			continue
		}
		if t.reason == "" {
			for i := range t.halves {
				if socketAborted(t.halves[i].src, !t.finished[1-i]) {
					t.cut(abortReason(i))
					break
				}
			}
		}
		for i := range t.halves {
			h := &t.halves[i]
			if t.reason == "" && h.blocked && !h.blockedUntil.IsZero() && !now.Before(h.blockedUntil) {
				until := h.blockedUntil
				h.writable = true
				l.advance(t)
				if !t.loop.left && t.reason == "" && h.blocked && h.blockedUntil.Equal(until) {
					h.writing = true
					l.finish(t, i, os.ErrDeadlineExceeded)
				}
			}
		}
		if !t.loop.left {
			l.advance(t)
		}
	}
}

// advance moves what the sockets of t give and take, and ends the tunnel when
// nothing is left to do.
func (l *tunnelLoop) advance(t *tunnel) {
	for {
		finished, closed := t.finished, t.closed
		l.pump(t, 0)
		l.pump(t, 1)
		if t.reason != "" && t.reason != "completed" {
			t.drain()
		}
		// The end of one direction or a reset may leave work for the other.
		if t.finished == finished && t.closed == closed {
			break
		}
	}
	if t.finished[0] && t.finished[1] && t.closed[0] && t.closed[1] {
		l.leave(t)
		return
	}
	if !t.loop.watched && t.clock.watches.Load() > 0 {
		t.loop.watched = true
		l.watched = append(l.watched, t)
		if l.tick.IsZero() {
			l.tick = time.Now().Add(abortPollInterval)
		}
	}
}

// leave forgets t and has its end logged. Writing a log line may block, so that
// is not for the loop.
func (l *tunnelLoop) leave(t *tunnel) {
	tunnelMemory.changed()
	if t.loop.list != nil {
		t.loop.list.remove(t)
	}
	l.forget(t)
	tunnelLoops.log.add(t)
}

// forget has the loop ignore further events for t.
func (l *tunnelLoop) forget(t *tunnel) {
	t.loop.left = true
	l.mu.Lock()
	l.freeSlot(t)
	l.mu.Unlock()
}

// pump moves bytes in one direction until a socket has nothing more to give or
// takes nothing more, or until the other tunnels should have their turn.
func (l *tunnelLoop) pump(t *tunnel, i int) {
	h := &t.halves[i]
	for round := 0; !t.finished[i]; {
		if h.holds() {
			// Only an abort of the source leaves time for the bytes on their way.
			if t.closed[1-i] || t.reason != "" && t.reason != abortReason(i) {
				h.drop()
				l.finish(t, i, os.ErrDeadlineExceeded)
				return
			}
			if !h.writable {
				return
			}
			if errno := l.write(t, i); errno != 0 {
				h.drop()
				h.writing = true
				l.finish(t, i, os.NewSyscallError("write", errno))
				return
			}
			continue
		}
		if t.reason != "" {
			l.finish(t, i, net.ErrClosed)
			return
		}
		if !h.readable {
			return
		}
		if round++; round > loopRounds {
			// epoll reports the socket again, behind those that wait now.
			if err := l.control(syscall.EPOLL_CTL_MOD, t, i, t.interest(i)); err != nil {
				l.finish(t, i, err)
			}
			return
		}
		n, errno := l.read(t, i)
		switch {
		case errno != 0:
			l.finish(t, i, os.NewSyscallError("read", errno))
			return
		case n > 0:
			l.touch(t)
		case h.readable:
			l.finish(t, i, nil)
			return
		}
	}
}

// interest returns the events that epoll reports for one side.
func (t *tunnel) interest(side int) uint32 {
	events := uint32(epollIn)
	if t.halves[1-side].wantsRoom {
		events |= syscall.EPOLLOUT
	}
	return events
}

func (l *tunnelLoop) touch(t *tunnel) {
	t.clock.touch()
	if li := t.loop.list; li != nil && li.tail != t {
		li.remove(t)
		li.push(t)
	}
}

// finish records the end of one direction.
func (l *tunnelLoop) finish(t *tunnel, i int, err error) {
	h := &t.halves[i]
	h.drop()
	h.unblock(t.clock)
	if err != nil {
		logForwardError(err, h.src.RemoteAddr(), h.dst.RemoteAddr())
	}
	if debugLogging() {
		slog.Debug("forward done", "from", h.src.RemoteAddr(), "to", h.dst.RemoteAddr())
	}
	t.finished[i] = true
	t.clock.watchWrite() // no more reads from this half
	if t.reason == "" {
		t.ended(halfResult{i, err})
	}
}

// read takes bytes from the source. It returns 0 bytes at the end of the stream
// and, with readable cleared, when there are none yet.
func (l *tunnelLoop) read(t *tunnel, i int) (int, syscall.Errno) {
	h, fd := &t.halves[i], t.loop.fds[i]
	if h.bulk {
		if n, errno, ok := h.fill(int(fd)); ok {
			return n, errno
		}
		h.bulk, h.noPipe = false, true
	}
	if l.buf == nil {
		l.buf = copyBufPool.Get().(*[]byte)
	}
	n, errno := socketRead(uintptr(fd), *l.buf)
	switch {
	case errno == syscall.EAGAIN:
		h.readable = false
		return 0, 0
	case errno != 0 || n == 0:
		return 0, errno
	}
	h.hold((*l.buf)[:n], 0)
	h.buf, l.buf = l.buf, nil
	h.bulk = n == len(*h.buf) && !h.noPipe
	// What arrives after a read that emptied the socket is a new event.
	h.readable = n == len(*h.buf) || h.ending
	return n, 0
}

// fill moves bytes from the source into a pipe. It reports false if that cannot
// be done.
func (h *loopHalf) fill(fd int) (int, syscall.Errno, bool) {
	pipe, err := getSplicePipe()
	if err != nil {
		return 0, 0, false
	}
	n, errno := rawSplice(fd, pipe.w, splicePipeSize)
	if errno == 0 && n > 0 {
		h.transfer = transferPool.Get().(*transfer)
		h.pipe, h.piped = pipe, n
		h.bulk = n >= spliceWorthwhile
		return n, 0, true
	}
	putSplicePipe(pipe)
	switch errno {
	case 0:
		return 0, 0, true
	case syscall.EAGAIN:
		h.readable = false
		return 0, 0, true
	case syscall.ECONNRESET, syscall.EPIPE:
		return 0, errno, true
	}
	return 0, 0, false
}

// write passes on what the direction holds.
func (l *tunnelLoop) write(t *tunnel, i int) syscall.Errno {
	h, fd := &t.halves[i], t.loop.fds[1-i]
	var n int
	var errno syscall.Errno
	if h.piped > 0 {
		n, errno = rawSplice(h.pipe.r, int(fd), h.piped)
	} else {
		n, errno = socketWrite(uintptr(fd), h.held)
	}
	switch {
	case errno == syscall.EAGAIN:
		h.writable = false
		if !h.blocked {
			h.blocked = true
			t.clock.watchWrite()
			if t.clock.timeout > 0 {
				h.blockedUntil = time.Now().Add(t.clock.timeout)
			}
		}
		if !h.wantsRoom {
			// If there is room by now, epoll reports it at once.
			h.wantsRoom = true
			if err := l.control(syscall.EPOLL_CTL_MOD, t, 1-i, t.interest(1-i)); err != nil {
				return syscall.EIO
			}
		}
		return 0
	case errno != 0:
		return errno
	case n == 0:
		return syscall.EIO
	}
	progress := h.wrote(n)
	h.unblock(t.clock)
	if progress {
		l.touch(t)
	}
	return 0
}

// wrote records that the destination took n bytes. It reports whether some of
// them are bytes of the tunnel.
func (h *tunnelHalf) wrote(n int) bool {
	if h.piped > 0 {
		h.sent += int64(n)
		if h.piped -= n; h.piped == 0 {
			putSplicePipe(h.pipe)
			h.moved()
		}
		return true
	}
	head := min(n, h.uncounted)
	h.uncounted -= head
	h.sent += int64(n - head)
	if h.held = h.held[n:]; len(h.held) == 0 {
		h.drop()
	}
	return n > head
}

func (h *loopHalf) unblock(clock *tunnelClock) {
	if h.blocked {
		h.blocked = false
		clock.writeDone()
	}
}

// drop gives up what is held.
func (h *loopHalf) drop() {
	if h.transfer == nil {
		return
	}
	if h.buf != nil {
		copyBufPool.Put(h.buf)
	}
	if h.piped > 0 {
		h.pipe.close() // it still has the bytes
	}
	h.moved()
}

// rawSplice does not tell Go's scheduler either, see socketRead. That would hand
// the processor to another thread during a longer call.
func rawSplice(from, to int, limit int) (int, syscall.Errno) {
	for {
		n, _, errno := syscall.RawSyscall6(syscall.SYS_SPLICE, uintptr(from), 0, uintptr(to), 0, uintptr(limit), spliceFlags)
		if errno == 0 {
			return int(n), 0
		}
		if errno != syscall.EINTR {
			return 0, errno
		}
	}
}
