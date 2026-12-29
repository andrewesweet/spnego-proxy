package bench

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

// Linux can reset a new connection if the handshake's last ACK and first data arrive together on two CPUs; S2 with a delay may excuse one proved reset.

const excusedPerRow = 1

func excusedPerRace(blocks int) int {
	switch {
	case blocks >= 24:
		return 4
	case blocks >= 12:
		return 3
	case blocks >= 6:
		return 2
	}
	return 1
}

func excuse(lost []load.LostTunnel, resets []int64) int {
	lost, resets = slices.Clone(lost), slices.Clone(resets)
	slices.SortFunc(lost, func(a, b load.LostTunnel) int { return cmp.Compare(a.End, b.End) })
	slices.Sort(resets)
	n := 0
	for _, t := range lost {
		i := slices.IndexFunc(resets, func(at int64) bool { return t.Start <= at && at <= t.End })
		if i >= 0 {
			resets = slices.Delete(resets, i, i+1)
			n++
		}
	}
	return n
}

func applyResets(row *Row, gen *load.Result, resets []int64, watchErr error) {
	if gen == nil {
		return
	}
	failed := gen.Errors.Total()
	if failed == 0 {
		return
	}
	proved := int64(excuse(gen.LostTunnels, resets))
	switch {
	case watchErr != nil:
		invalidate(row, "no failure excused: "+watchErr.Error())
	case proved < failed:
		invalidate(row, fmt.Sprintf("%d of %d failures are no proved reset by the kernel", failed-proved, failed))
	case failed > excusedPerRow:
		invalidate(row, fmt.Sprintf("%d resets by the kernel, and a row may have %d", failed, excusedPerRow))
	default:
		row.Excused = failed
	}
}

// A kernel reset shows as a bare RST from the upstream port and no FIN or RST-with-ACK from the proxy side after it. A socket that is gone answers with a bare RST; a close with unread data sends RST with ACK.
type connEnds struct {
	port  uint16
	conns map[uint16]connState
	fatal []int64
	all   int
}

type connState struct {
	ended bool
	reset int64
}

func (c *connEnds) resets() []int64 {
	out := slices.Clone(c.fatal)
	for _, s := range c.conns {
		if s.reset != 0 {
			out = append(out, s.reset)
		}
	}
	slices.Sort(out)
	return out
}

const (
	flagFIN = 1 << iota
	flagSYN
	flagRST
	_
	flagACK
)

func (c *connEnds) packet(b []byte, at int64) {
	if len(b) < 20 {
		return
	}
	tcp := b[min(len(b), int(b[0]&15)*4):]
	if len(tcp) < 14 {
		return
	}
	from, to, flags := binary.BigEndian.Uint16(tcp), binary.BigEndian.Uint16(tcp[2:]), tcp[13]
	switch bare := flags&flagRST != 0 && flags&flagACK == 0; {
	case to == c.port && flags&flagSYN != 0:
		if s := c.conns[from]; s.reset != 0 {
			c.fatal = append(c.fatal, s.reset)
		}
		delete(c.conns, from)
	case to == c.port && bare:
		c.conns[from] = connState{true, c.conns[from].reset}
	case to == c.port:
		c.conns[from] = connState{ended: true}
	case from == c.port && flags&flagSYN == 0 && !c.conns[to].ended:
		s := connState{ended: true}
		if bare {
			s.reset = at
			c.all++
		}
		c.conns[to] = s
	}
}

type resetWatch struct {
	fd   int
	ends connEnds
	err  error
	stop chan struct{}
	done chan struct{}
}

const (
	soAttachFilter   = 26
	soTimestampNS    = 35
	solPacket        = 263
	packetStatistics = 6
	watchPause       = 5 * time.Millisecond
)

// Needs CAP_NET_RAW (the lab's private network has it).
func watchResets(addr string) (*resetWatch, error) {
	_, text, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(text, 10, 16)
	if err != nil {
		return nil, err
	}
	// Without a protocol the socket gets nothing until it is bound, so the filter comes first.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("record packets: %w", err)
	}
	w := &resetWatch{fd: fd, ends: connEnds{port: uint16(port), conns: map[uint16]connState{}}, stop: make(chan struct{}), done: make(chan struct{})}
	// Bound to IPv4 it sees each packet once, as it arrives.
	ipv4 := binary.NativeEndian.Uint16([]byte{syscall.ETH_P_IP >> 8, syscall.ETH_P_IP & 0xff})
	if err := errors.Join(
		attachFilter(fd, endFilter(uint32(port))),
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soTimestampNS, 1),
		syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: ipv4}),
	); err != nil {
		return nil, errors.Join(fmt.Errorf("record packets: %w", err), syscall.Close(fd))
	}
	go func() {
		defer close(w.done)
		for {
			select {
			case <-w.stop:
				w.drain()
				return
			case <-time.After(watchPause):
				w.drain()
			}
		}
	}()
	return w, nil
}

func (w *resetWatch) finish() (resets []int64, all int, err error) {
	close(w.stop)
	<-w.done
	lost, err := w.dropped()
	if lost > 0 {
		err = fmt.Errorf("the packet record lost %d packets", lost)
	}
	return w.ends.resets(), w.ends.all, errors.Join(w.err, err, syscall.Close(w.fd))
}

func (w *resetWatch) drain() {
	b, oob := make([]byte, 128), make([]byte, 64)
	for {
		n, oobn, _, _, err := syscall.Recvmsg(w.fd, b, oob, 0)
		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EAGAIN):
			return
		case err != nil:
			w.err = os.NewSyscallError("recvmsg", err)
			return
		}
		at, err := packetTime(oob[:oobn])
		if err != nil {
			w.err = err
			return
		}
		w.ends.packet(b[:n], at)
	}
}

func packetTime(oob []byte) (int64, error) {
	list, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, err
	}
	for _, m := range list {
		if m.Header.Level == syscall.SOL_SOCKET && m.Header.Type == soTimestampNS && len(m.Data) >= 16 {
			return int64(binary.NativeEndian.Uint64(m.Data))*1e9 + int64(binary.NativeEndian.Uint64(m.Data[8:])), nil
		}
	}
	return 0, errors.New("a recorded packet has no time")
}

func (w *resetWatch) dropped() (uint32, error) {
	var stats [2]uint32
	size := uint32(unsafe.Sizeof(stats))
	_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(w.fd), solPacket, packetStatistics, uintptr(unsafe.Pointer(&stats)), uintptr(unsafe.Pointer(&size)), 0)
	if e != 0 {
		return 0, os.NewSyscallError("getsockopt", e)
	}
	return stats[1], nil
}

func endFilter(port uint32) []syscall.SockFilter {
	const (
		loadByte = syscall.BPF_LD | syscall.BPF_B
		loadHalf = syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND
		equal    = syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K
	)
	return []syscall.SockFilter{
		{Code: loadByte | syscall.BPF_ABS, K: 9},
		{Code: equal, K: syscall.IPPROTO_TCP, Jf: 8},
		{Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH, K: 0},
		{Code: loadByte | syscall.BPF_IND, K: 13},
		{Code: syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K, K: flagFIN | flagSYN | flagRST, Jf: 5},
		{Code: loadHalf, K: 0},
		{Code: equal, K: port, Jt: 2},
		{Code: loadHalf, K: 2},
		{Code: equal, K: port, Jf: 1},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 128},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
	}
}

func attachFilter(fd int, f []syscall.SockFilter) error {
	prog := syscall.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	_, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, soAttachFilter, uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0)
	runtime.KeepAlive(f)
	if e != 0 {
		return os.NewSyscallError("setsockopt", e)
	}
	return nil
}

func (p *pool) tooManyExcused(scenario string) map[string]string {
	ids := p.blockIDs(scenario)
	out := map[string]string{}
	for _, c := range p.opts.Contestants {
		for _, blocks := range []int{12, len(ids)} {
			if blocks > len(ids) {
				continue
			}
			n := 0
			for _, row := range p.rows {
				if row.Scenario == scenario && row.Contestant == c.Name && row.Valid && !row.Discarded && slices.Contains(ids[:blocks], strconv.Itoa(row.Block)) {
					n += int(row.Excused)
				}
			}
			if limit := excusedPerRace(blocks); n > limit {
				out[c.Name] = fmt.Sprintf("%d excused in %d blocks, %d allowed", n, blocks, limit)
			}
		}
	}
	return out
}

func (p *pool) renderFailures() string {
	const sc = "S2"
	if !slices.ContainsFunc(p.rows, func(r Row) bool { return r.Scenario == sc && r.Version >= 2 }) {
		return ""
	}
	blocks := len(p.blockIDs(sc))
	over := p.tooManyExcused(sc)
	var b strings.Builder
	fmt.Fprintf(&b, "## Failed tunnels\n\nA row of %s with a delay may have %d failure excused, and a contestant %d in %d blocks, if the lab's packet record proves a reset by the kernel. Any other failure makes its row invalid. A failed tunnel counts with the time limit in p50 and p99.\n\n", sc, excusedPerRow, excusedPerRace(blocks), blocks)
	b.WriteString("| Contestant | Tunnels, all rows | Failed | Excused | Not excused | Resets by the kernel seen | Verdict |\n|---|---:|---:|---:|---:|---:|---|\n")
	for _, c := range p.opts.Contestants {
		var tunnels, failed, excused int64
		seen, spoiled := 0, 0
		for _, row := range p.rows {
			if row.Scenario == sc && row.Contestant == c.Name {
				tunnels += row.Scheduled
				failed += row.Errors.Total
				excused += row.Excused
				seen += row.KernelResets
				if row.Errors.Total > row.Excused {
					spoiled++
				}
			}
		}
		verdict := cmp.Or(over[c.Name], "within the limit")
		if spoiled > 0 {
			verdict += fmt.Sprintf(", but %d invalid rows", spoiled)
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %s |\n", c.Name, tunnels, failed, excused, failed-excused, seen, verdict)
	}
	b.WriteString("\n")
	return b.String()
}
