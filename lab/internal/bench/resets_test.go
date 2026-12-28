package bench

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

// tcpPacket builds the parts of a packet that connEnds reads.
func tcpPacket(from, to uint16, flags byte, options int) []byte {
	b := make([]byte, 20+options+20)
	b[0] = 0x40 | byte((20+options)/4)
	b[9] = syscall.IPPROTO_TCP
	tcp := b[20+options:]
	binary.BigEndian.PutUint16(tcp, from)
	binary.BigEndian.PutUint16(tcp[2:], to)
	tcp[13] = flags
	return b
}

func TestOnlyABareResetFromTheUpstreamCounts(t *testing.T) {
	const up, proxy, other = 3128, 40000, 40001
	type packet struct {
		from, to uint16
		flags    byte
	}
	open := []packet{{proxy, up, flagSYN}, {up, proxy, flagSYN | flagACK}}
	for name, tc := range map[string]struct {
		then []packet
		want int
	}{
		"reset by the kernel":              {[]packet{{up, proxy, flagRST}}, 1},
		"and the proxy answers it":         {[]packet{{up, proxy, flagRST}, {proxy, up, flagRST}, {up, proxy, flagRST}}, 1},
		"the proxy resets first":           {[]packet{{proxy, up, flagRST | flagACK}, {up, proxy, flagRST}}, 0},
		"the proxy resets without ACK":     {[]packet{{proxy, up, flagRST}, {up, proxy, flagRST}}, 0},
		"the proxy ends first":             {[]packet{{proxy, up, flagFIN | flagACK}, {up, proxy, flagRST}}, 0},
		"the upstream ends":                {[]packet{{up, proxy, flagFIN | flagACK}, {up, proxy, flagRST}}, 0},
		"the upstream program resets":      {[]packet{{up, proxy, flagRST | flagACK}}, 0},
		"another connection was ended":     {[]packet{{other, up, flagRST}, {up, proxy, flagRST}}, 1},
		"the port is used again":           {[]packet{{proxy, up, flagRST}, {proxy, up, flagSYN}, {up, proxy, flagRST}}, 1},
		"only the first of two":            {[]packet{{up, proxy, flagRST}, {up, proxy, flagRST}}, 1},
		"twice, on two connections":        {[]packet{{up, proxy, flagRST}, {proxy, up, flagSYN}, {up, proxy, flagRST}}, 2},
		"without harm, the proxy ends":     {[]packet{{up, proxy, flagRST}, {proxy, up, flagFIN | flagACK}}, 0},
		"without harm, the proxy resets":   {[]packet{{up, proxy, flagRST}, {proxy, up, flagRST | flagACK}, {proxy, up, flagRST}}, 0},
		"a normal end":                     {[]packet{{proxy, up, flagFIN | flagACK}, {up, proxy, flagFIN | flagACK}}, 0},
		"between two others on the host":   {[]packet{{up + 1, proxy, flagRST}}, 0},
		"no packet that opens or ends one": {nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			c := connEnds{port: up, conns: map[uint16]connState{}}
			for i, p := range slices.Concat(open, tc.then) {
				c.packet(tcpPacket(p.from, p.to, p.flags, 4*(i%3)), int64(i+1))
			}
			c.packet(nil, 0)
			c.packet([]byte{0x4f, 19: 0}, 0)
			if got := len(c.resets()); got != tc.want {
				t.Errorf("%d resets by the kernel, want %d", got, tc.want)
			}
		})
	}
}

func TestExcuse(t *testing.T) {
	for name, tc := range map[string]struct {
		lost   []load.LostTunnel
		resets []int64
		want   int
	}{
		"inside":                       {[]load.LostTunnel{{Start: 10, End: 20}}, []int64{15}, 1},
		"at its ends":                  {[]load.LostTunnel{{Start: 10, End: 20}, {Start: 30, End: 40}}, []int64{10, 40}, 2},
		"before and after":             {[]load.LostTunnel{{Start: 10, End: 20}}, []int64{9, 21}, 0},
		"one reset for one tunnel":     {[]load.LostTunnel{{Start: 10, End: 20}, {Start: 11, End: 21}}, []int64{15}, 1},
		"the short one gets the first": {[]load.LostTunnel{{Start: 10, End: 40}, {Start: 11, End: 20}}, []int64{35, 15}, 2},
		"harmless resets":              {nil, []int64{1, 2, 3}, 0},
	} {
		if got := excuse(tc.lost, tc.resets); got != tc.want {
			t.Errorf("%s: %d excused, want %d", name, got, tc.want)
		}
	}
}

func TestRowExcusesAllItsFailuresOrNone(t *testing.T) {
	one := []load.LostTunnel{{Start: 10, End: 20}}
	two := []load.LostTunnel{{Start: 10, End: 20}, {Start: 30, End: 40}}
	for name, tc := range map[string]struct {
		errs    load.Errors
		lost    []load.LostTunnel
		resets  []int64
		watch   error
		excused int64
		reason  string // empty: valid
	}{
		"no failure":                {resets: []int64{15}},
		"proved":                    {errs: load.Errors{Status: 1}, lost: one, resets: []int64{15}, excused: 1},
		"no reset":                  {errs: load.Errors{Status: 1}, lost: one, reason: "1 of 1 failures are no proved reset"},
		"another kind of failure":   {errs: load.Errors{Reset: 1}, resets: []int64{15}, reason: "1 of 1 failures are no proved reset"},
		"one proved and one other":  {errs: load.Errors{Status: 1, Timeout: 1}, lost: one, resets: []int64{15}, reason: "1 of 2 failures are no proved reset"},
		"two proved, one allowed":   {errs: load.Errors{Status: 2}, lost: two, resets: []int64{15, 35}, reason: "2 resets by the kernel, and a row may have 1"},
		"the record lost something": {errs: load.Errors{Status: 1}, lost: one, resets: []int64{15}, watch: errors.New("lost 3 packets"), reason: "lost 3 packets"},
	} {
		t.Run(name, func(t *testing.T) {
			row := Row{Valid: true}
			gen := &load.Result{Errors: tc.errs, LostTunnels: tc.lost}
			applyResets(&row, gen, tc.resets, tc.watch)
			validateGenerator(&row, gen)
			if row.Excused != tc.excused || row.Valid != (tc.reason == "") || !strings.Contains(row.InvalidReason, tc.reason) {
				t.Errorf("excused %d, valid %t: %q", row.Excused, row.Valid, row.InvalidReason)
			}
		})
	}
}

func TestRaceLimitsExcusedFailures(t *testing.T) {
	for _, tc := range []struct {
		blocks int
		at     []int // blocks in which "new" had an excused failure
		over   bool
	}{
		{12, nil, false},
		{12, []int{0, 5, 11}, false},
		{12, []int{0, 5, 6, 11}, true},
		{24, []int{0, 5, 11, 20}, false},
		{24, []int{0, 5, 11, 13, 20}, true},
		{24, []int{0, 1, 2, 3}, true}, // the first 12 blocks decide the gain
		{6, []int{0, 1}, false},
		{6, []int{0, 1, 2}, true},
		{1, []int{0}, false},
	} {
		t.Run(fmt.Sprint(tc.blocks, tc.at), func(t *testing.T) {
			var rows []Row
			for _, row := range plantedRows(tc.blocks) {
				row.Scenario, row.Version, row.Scheduled = "S2", 2, 3250
				row.Metrics = map[string]float64{"cpu_ms_per_tunnel": 1, "p50_ms": 1, "p99_ms": 2}
				if row.Contestant == "new" && slices.Contains(tc.at, row.Block) {
					row.Excused, row.KernelResets, row.Errors = 1, 2, ErrorsJSON{Status: 1, Total: 1}
				}
				rows = append(rows, row)
			}
			report, err := PoolReport([]string{plantedSession(t, rows)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(report, "| not measured |"); got != tc.over {
				t.Errorf("not measured: %t, want %t", got, tc.over)
			}
			n := len(tc.at)
			verdict := "within the limit"
			if tc.over {
				verdict = "excused in"
			}
			want := fmt.Sprintf("| new | %d | %d | %d | 0 | %d | ", 3250*tc.blocks, n, n, 2*n)
			if i := strings.Index(report, want); i < 0 || !strings.Contains(strings.SplitN(report[i:], "\n", 2)[0], verdict) {
				t.Errorf("the report lacks %q with %q", want, verdict)
			}
			if limit := fmt.Sprintf("a contestant %d in %d blocks", excusedPerRace(tc.blocks), tc.blocks); !strings.Contains(report, limit) {
				t.Errorf("the report lacks %q", limit)
			}
		})
	}
}

// The upstream's socket vanishes without a packet (TCP_REPAIR), so the kernel answers
// the request with the same reset as in the race. It needs the rights of the lab's
// private network: `unshare -rn go test -run ResetWatch ./internal/bench`.
func TestResetWatch(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	watch, err := watchResets(ln.Addr().String())
	if errors.Is(err, syscall.EPERM) {
		t.Skip("needs CAP_NET_RAW")
	}
	if err != nil {
		t.Fatal(err)
	}
	pair := func() (client, server *net.TCPConn) {
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.TCPConn), s.(*net.TCPConn)
	}
	read := func(c net.Conn) error {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := c.Read(make([]byte, 1))
		return err
	}

	client, server := pair() // the proxy ends its connection
	client.Close()
	_ = read(server)
	server.Close()
	client, server = pair() // the proxy resets it
	_ = client.SetLinger(0)
	client.Close()
	_ = read(server)
	server.Close()

	client, server = pair()
	raw, err := server.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	const tcpRepair = 19
	var failed error
	_ = raw.Control(func(fd uintptr) { failed = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpRepair, 1) })
	if errors.Is(failed, syscall.EPERM) {
		_, _, _ = watch.finish()
		t.Skip("needs CAP_NET_ADMIN")
	}
	server.Close()
	start := time.Now().UnixNano()
	if _, err := client.Write([]byte("CONNECT")); err != nil {
		t.Fatal(err)
	}
	if err := read(client); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("the proxy's side read %v", err)
	}
	end := time.Now().UnixNano()
	client.Close()
	resets, all, err := watch.finish()
	if err != nil || all != 1 || len(resets) != 1 || resets[0] < start || resets[0] > end {
		t.Errorf("resets %v, %v, want one between %d and %d", resets, err, start, end)
	}
}
