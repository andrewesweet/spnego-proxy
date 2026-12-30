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

type tunnelLoop struct {
	ep   int
	file *os.File
	raw  syscall.RawConn

	shared guarded[loopShared]
}

type loopShared struct {
	slots    []*tunnel
	free     []int32
	joined   []*tunnel
	forces   map[context.Context]struct{}
	forced   []context.Context
	deadline time.Time
}

// loopRun is the state that belongs to the goroutine of the loop.
type loopRun struct {
	*tunnelLoop

	events       [eventBatch]syscall.EpollEvent
	batch        [eventBatch]*tunnel
	idle         []*idleList
	watched      []*tunnel
	nextLook     time.Time
	setups       idleList
	nextSetupEnd time.Time
	relays       []*idleList
	buf          *[]byte
	answer       []byte
	own          ownWait
}

type loopTunnel struct {
	slot       int32
	fds        [2]int32
	watched    bool
	done       func()
	list       *idleList
	prev, next *tunnel
	phase      loopPhase
}

// loopPhase is a *loopSetup, a *loopRelay or an openPhase, and nil outside a loop.
type loopPhase interface {
	waitsUnder(ctx context.Context) bool
}

type openPhase struct{}

func (openPhase) waitsUnder(context.Context) bool { return false }

func (t *loopTunnel) left() bool { return t.phase == nil }

type loopHalf struct {
	*transfer
	readable, writable bool
	readToEnd          bool
	wantsRoom          bool
	bulk, noPipe       bool
	blocked            bool
	destinationFailed  bool
}

type transfer struct {
	held          []byte
	buf           *[]byte
	agreementLeft int
	pipe          filledPipe
	blockedUntil  time.Time
}

var transferPool = sync.Pool{New: func() any { return new(transfer) }}

func (h *loopHalf) holds() bool { return h.transfer != nil }

func (h *loopHalf) hold(p []byte, uncounted int) {
	if len(p) > 0 {
		h.transfer = transferPool.Get().(*transfer)
		h.held, h.agreementLeft = p, uncounted
	}
}

func (h *loopHalf) moved() {
	*h.transfer = transfer{}
	transferPool.Put(h.transfer)
	h.transfer = nil
}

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
	loopRounds  = 4
	eventBatch  = 128
	loopWakeNow = 1
)

var tunnelLoops struct {
	once sync.Once
	log  *closingLog
	all  []*tunnelLoop
	next atomic.Uint32
}

func startTunnelLoops() {
	tunnelLoops.log = newClosingLog()
	for _, l := range newTunnelLoops(max(runtime.GOMAXPROCS(0), int(processorLimit.Load()))) {
		tunnelLoops.all = append(tunnelLoops.all, l.tunnelLoop)
		go l.run()
	}
}

func newTunnelLoops(n int) (loops []*loopRun) {
	for range n {
		l, err := newTunnelLoop()
		if err != nil {
			slog.Debug("no event loop for tunnels", "error", err)
			break
		}
		loops = append(loops, &loopRun{tunnelLoop: l})
	}
	for _, l := range loops {
		l.own.never = len(loops) > 1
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
	l := &tunnelLoop{ep: ep, file: os.NewFile(uintptr(ep), "epoll")}
	l.shared.value.forces = map[context.Context]struct{}{}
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

func (t *tunnel) joinLoop(done func()) bool {
	if r, ok := t.loop.phase.(*loopRelay); ok {
		t.joinRelay(r, done)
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
	s := l.shared.lock()
	defer l.shared.unlock()
	t.loop = loopTunnel{slot: s.takeSlot(t), fds: fds, done: done, phase: openPhase{}}
	for side := range fds {
		if err := l.control(syscall.EPOLL_CTL_ADD, t, side, epollIn); err != nil {
			if side == 1 {
				_ = syscall.EpollCtl(l.ep, syscall.EPOLL_CTL_DEL, client.fd, nil)
			}
			s.freeSlot(t)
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
		if h.holds() {
			if n, errno := socketWrite(uintptr(fds[1-i]), h.held); errno == 0 && h.wrote(n) {
				t.clock.touch()
			}
		}
	}
	s.joined = append(s.joined, t)
	l.watchForce(t.force, s)
	if t.halves[0].holds() || t.halves[1].holds() {
		l.wakeBy(s, time.Unix(loopWakeNow, 0))
	} else if t.clock.timeout > 0 {
		l.wakeBy(s, time.Now().Add(t.clock.timeout))
	}
	return true
}

func (s *loopShared) takeSlot(t *tunnel) int32 {
	if n := len(s.free); n > 0 {
		slot := s.free[n-1]
		s.free, s.slots[slot] = s.free[:n-1], t
		return slot
	}
	s.slots = append(s.slots, t)
	return int32(len(s.slots) - 1) //nolint:gosec // limited by the number of descriptors
}

func (s *loopShared) freeSlot(t *tunnel) {
	s.slots[t.loop.slot] = nil
	s.free = append(s.free, t.loop.slot)
	t.loop.slot = -1 // a second end must not free the slot of another tunnel
}

func (l *tunnelLoop) watchForce(ctx context.Context, s *loopShared) {
	if ctx == nil || ctx.Done() == nil {
		return
	}
	if _, known := s.forces[ctx]; !known {
		s.forces[ctx] = struct{}{}
		context.AfterFunc(ctx, func() { l.force(ctx) })
	}
}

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
			break
		}
	}
	return all
}

func (l *tunnelLoop) wakeBy(s *loopShared, at time.Time) {
	if s.deadline.IsZero() || at.Before(s.deadline) {
		s.deadline = at
		_ = l.file.SetReadDeadline(at)
	}
}

func (l *tunnelLoop) force(ctx context.Context) {
	s := l.shared.lock()
	defer l.shared.unlock()
	delete(s.forces, ctx)
	s.forced = append(s.forced, ctx)
	l.wakeBy(s, time.Unix(loopWakeNow, 0))
}

func (l *tunnelLoop) control(op int, t *tunnel, side int, events uint32) error {
	ev := syscall.EpollEvent{Events: events | epollEdge, Fd: t.loop.slot, Pad: int32(side)} //nolint:gosec // 0 or 1
	return os.NewSyscallError("epoll_ctl", syscall.EpollCtl(l.ep, op, int(t.loop.fds[side]), &ev))
}

// watchListener lets a new client end the wait of the loop in its own set. The
// goroutine that accepts it hears of it from Go's poller.
func (l *tunnelLoop) watchListener(fd int) {
	ev := syscall.EpollEvent{Events: epollIn | epollEdge, Fd: -1}
	_ = syscall.EpollCtl(l.ep, syscall.EPOLL_CTL_ADD, fd, &ev) // without it the client waits a little longer
}

func (l *loopRun) run() {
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

func (l *loopRun) turn(uintptr) bool {
	var waits bool
	for begun := (time.Time{}); ; {
		n := l.poll(waits)
		s := l.shared.lock()
		joined := s.takeJoined()
		for i := range n {
			l.batch[i] = nil
			if slot := l.events[i].Fd; slot >= 0 {
				l.batch[i] = s.slots[slot]
			} else {
				l.own.newClient = true
			}
		}
		l.shared.unlock()
		l.admit(joined)
		for i := range n {
			t := l.batch[i]
			l.batch[i] = nil
			if t == nil || t.loop.left() {
				continue
			}
			side, events := int(l.events[i].Pad), l.events[i].Events
			if events&(epollIn|epollGone) != 0 {
				h := &t.halves[side]
				h.readable = true
				h.readToEnd = h.readToEnd || events&^(syscall.EPOLLIN|syscall.EPOLLOUT) != 0
			}
			if events&(syscall.EPOLLOUT|epollGone) != 0 {
				t.halves[1-side].writable = true
			}
			switch phase := t.loop.phase.(type) {
			case *loopSetup:
				l.setUp(t, phase, side, events)
			case *loopRelay:
				l.serveRelay(t, phase)
			default:
				l.advance(t)
			}
		}
		l.arm()
		if n < len(l.events) {
			if waits = l.own.next(waits, n, &begun); !waits {
				return false
			}
			continue
		}
		if l.due() {
			l.clocks()
		}
	}
}

func (l *loopRun) due() bool {
	s := l.shared.lock()
	defer l.shared.unlock()
	return !s.deadline.IsZero() && !time.Now().Before(s.deadline)
}

func (l *loopRun) poll(waits bool) int {
	if waits {
		return l.own.poll(l.ep, l.events[:])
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

func (s *loopShared) takeJoined() []*tunnel {
	joined := s.joined
	s.joined = nil
	return joined
}

func (l *loopRun) admit(joined []*tunnel) {
	for _, t := range joined {
		switch phase := t.loop.phase.(type) {
		case *loopSetup:
			l.setups.push(t)
			l.nextSetupEnd = earlier(l.nextSetupEnd, phase.stepEnds)
		case *loopRelay:
			l.await(t, phase, phase.waitBegan, phase.s.cfg.ReadTimeout)
		default:
			if timeout := t.clock.timeout; timeout > 0 {
				t.loop.list = l.idleListFor(timeout)
				t.loop.list.push(t)
			}
			if t.halves[0].holds() || t.halves[1].holds() {
				l.advance(t)
			}
		}
	}
}

func (l *loopRun) idleListFor(timeout time.Duration) *idleList {
	for _, li := range l.idle {
		if li.timeout == timeout {
			return li
		}
	}
	li := &idleList{timeout: timeout}
	l.idle = append(l.idle, li)
	return li
}

func (l *loopRun) arm() {
	next := earlier(l.nextLook, l.nextSetupEnd)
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
			next = earlier(next, li.head.loop.phase.(*loopRelay).waitEnds)
		}
	}
	if next.IsZero() {
		return
	}
	l.wakeBy(l.shared.lock(), next)
	l.shared.unlock()
}

func (l *loopRun) clocks() {
	s := l.shared.lock()
	s.deadline = time.Time{}
	_ = l.file.SetReadDeadline(time.Time{})
	joined, forced := s.takeJoined(), s.forced
	s.forced = nil
	var cut []*tunnel
	if len(forced) > 0 {
		for _, t := range s.slots {
			if t == nil {
				continue
			}
			if slices.ContainsFunc(forced, func(ctx context.Context) bool {
				return t.force == ctx || t.loop.phase.waitsUnder(ctx)
			}) {
				cut = append(cut, t)
			}
		}
	}
	l.shared.unlock()
	l.admit(joined)
	for _, t := range cut {
		switch phase := t.loop.phase.(type) {
		case *loopSetup:
			l.abandon(t, phase)
		case *loopRelay:
			l.endRelay(t, phase)
		case openPhase:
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
	if !l.nextSetupEnd.IsZero() && !time.Now().Before(l.nextSetupEnd) {
		l.expire(time.Now())
	}
	if !l.nextLook.IsZero() && !time.Now().Before(l.nextLook) {
		l.look()
	}
	l.arm()
}

func (l *loopRun) idled(t *tunnel) {
	if t.reason == "" {
		for i := range t.halves {
			t.halves[i].readable, t.halves[i].writable = true, true
		}
		l.advance(t)
		if !t.clock.idle() {
			return
		}
	}
	if t.loop.left() {
		return
	}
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

func (l *loopRun) look() {
	l.nextLook = time.Time{}
	watched := l.watched
	l.watched = nil
	now := time.Now()
	for _, t := range watched {
		t.loop.watched = false
		if t.loop.left() || t.clock.watches.Load() == 0 {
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
				if !t.loop.left() && t.reason == "" && h.blocked && h.blockedUntil.Equal(until) {
					h.destinationFailed = true
					l.finish(t, i, os.ErrDeadlineExceeded)
				}
			}
		}
		if !t.loop.left() {
			l.advance(t)
		}
	}
}

func (l *loopRun) advance(t *tunnel) {
	for {
		finished, closed := t.finished, t.closed
		l.pump(t, 0)
		l.pump(t, 1)
		if t.reason != "" && t.reason != "completed" {
			t.drain()
		}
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
		if l.nextLook.IsZero() {
			l.nextLook = time.Now().Add(abortPollInterval)
		}
	}
}

func (l *loopRun) leave(t *tunnel) {
	tunnelMemory.changed()
	if t.loop.list != nil {
		t.loop.list.remove(t)
	}
	l.forget(t)
	tunnelLoops.log.add(t)
}

func (l *loopRun) forget(t *tunnel) {
	s := l.shared.lock()
	t.loop.phase = nil
	s.freeSlot(t)
	l.shared.unlock()
}

func (l *loopRun) pump(t *tunnel, i int) {
	h := &t.halves[i]
	for round := 0; !t.finished[i]; {
		if h.holds() {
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
				h.destinationFailed = true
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
			// EPOLL_CTL_MOD queues a readable socket again, behind those that wait now.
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

func (t *tunnel) interest(side int) uint32 {
	events := uint32(epollIn)
	if t.halves[1-side].wantsRoom {
		events |= syscall.EPOLLOUT
	}
	return events
}

func (l *loopRun) touch(t *tunnel) {
	t.clock.touch()
	if li := t.loop.list; li != nil && li.tail != t {
		li.remove(t)
		li.push(t)
	}
}

func (l *loopRun) finish(t *tunnel, i int, err error) {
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
	t.clock.watchWrite()
	if t.reason == "" {
		t.ended(halfResult{i, err})
	}
}

func (l *loopRun) read(t *tunnel, i int) (int, syscall.Errno) {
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
	// epoll is edge-triggered: what arrives after the socket was empty is a new event.
	h.readable = n == len(*h.buf) || h.readToEnd
	return n, 0
}

func (h *loopHalf) fill(fd int) (int, syscall.Errno, bool) {
	pipe, err := getSplicePipe()
	if err != nil {
		return 0, 0, false
	}
	n, errno := rawSplice(fd, pipe.w, splicePipeSize)
	if errno == 0 && n > 0 {
		h.transfer = transferPool.Get().(*transfer)
		h.pipe = filledPipe{pipe, n}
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

func (l *loopRun) write(t *tunnel, i int) syscall.Errno {
	h, fd := &t.halves[i], t.loop.fds[1-i]
	var n int
	var errno syscall.Errno
	if h.pipe.left > 0 {
		n, errno = rawSplice(h.pipe.r, int(fd), h.pipe.left)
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

func (h *tunnelHalf) wrote(n int) bool {
	if h.pipe.left > 0 {
		h.sent += int64(n)
		if h.pipe.gave(n) {
			h.moved()
		}
		return true
	}
	head := min(n, h.agreementLeft)
	h.agreementLeft -= head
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

func (h *loopHalf) drop() {
	if h.transfer == nil {
		return
	}
	if h.buf != nil {
		copyBufPool.Put(h.buf)
	}
	h.pipe.discard()
	h.moved()
}

// rawSplice must not hand the processor to another thread during a longer call.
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
