package bench

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestOtherTicksSkipsOursAndKernelThreads(t *testing.T) {
	procs := map[int]procStat{
		1:  {0, 5},
		2:  {0, 100},
		20: {2, 100},  // kernel thread
		50: {1, 7},    // someone else
		60: {50, 100}, // us
		61: {60, 100}, // our child
		62: {61, 100}, // our grandchild
	}
	if got := otherTicks(procs, 60); got != 12 {
		t.Fatalf("otherTicks = %d, want 12", got)
	}
}

func TestParseProcStatWithAwkwardName(t *testing.T) {
	p, ok := parseProcStat("7 (a) b (c)) S 3 7 7 0 -1 0 0 0 0 0 10 20 30 40 20 0 1 0 5\n")
	if !ok || p.ppid != 3 || p.ticks != 100 {
		t.Fatalf("got %+v ok=%v", p, ok)
	}
}

func TestCacheDropsReadsTheKernelCounter(t *testing.T) {
	if got := cacheDrops("pgmajfault 9\ndrop_pagecache 12\ndrop_slab 3\n"); got != 12 {
		t.Fatalf("cacheDrops = %d, want 12", got)
	}
	if !strings.Contains(readFile("/proc/vmstat"), "\ndrop_pagecache ") {
		t.Fatal("this kernel does not report drop_pagecache, so a drop would go unseen")
	}
}

func TestReclaimedPagesReadsTheKernelCounter(t *testing.T) {
	if got := reclaimedPages("pgsteal 9\npgsteal_kswapd 3\npgsteal_direct 12\npgsteal_khugepaged 1\n"); got != 12 {
		t.Fatalf("reclaimedPages = %d, want 12", got)
	}
	if stat := readFile(sharedMemoryStat); stat != "" && !strings.Contains(stat, "\npgsteal_direct ") {
		t.Fatal("this kernel does not report pgsteal_direct, so a reclaim would go unseen")
	}
}

func TestReclaimDisturbsARun(t *testing.T) {
	for _, tc := range []struct {
		pages int64
		want  bool
	}{{0, false}, {maxReclaimedPages, false}, {maxReclaimedPages + 1, true}} {
		var row Row
		row.disturbance(otherCPUSample{freed: 7}, otherCPUSample{freed: 7 + tc.pages})
		if got := row.disturbed(); got != tc.want {
			t.Errorf("%d pages: disturbed = %v, want %v", tc.pages, got, tc.want)
		}
	}
}

// Apply known CPU deltas to one process snapshot. Unrelated changes in
// load between two live samples used to count against the child.
func TestOtherCoresSeesOnlyOutsiders(t *testing.T) {
	procs := readProcs()
	self := os.Getpid()
	if _, ok := procs[self]; !ok {
		t.Fatal("process snapshot lacks this test")
	}
	start := otherCPUSample{ticks: otherTicks(procs, self), at: time.Now()}
	end := otherCPUSample{at: start.at.Add(time.Second)}
	// Negative IDs cannot collide with live processes.
	procs[-1] = procStat{ppid: self, ticks: userHZ}
	end.ticks = otherTicks(procs, self)
	if got := otherCores(start, end); got != 0 {
		t.Fatalf("own child contributed %g cores", got)
	}
	procs[-2] = procStat{ppid: 1, ticks: userHZ}
	end.ticks = otherTicks(procs, self)
	if got := otherCores(start, end); got != 1 {
		t.Fatalf("outside process contributed %g cores, want 1", got)
	}
}

func TestReadTCPCounters(t *testing.T) {
	const netstat = "TcpExt: SyncookiesSent ListenOverflows TCPTimeouts TCPMemoryPressures TCPMemoryPressuresChrono TCPSynRetrans\n" +
		"TcpExt: 1 5244 7943 10 34656 7900\nIpExt: InNoRoutes TCPTimeouts\nIpExt: 0 9\n"
	want := tcpCounters{pressures: 10, timeouts: 43, overflows: 5244}
	if got := readTCPCounters(netstat); got != want {
		t.Errorf("readTCPCounters = %+v, want %+v", got, want)
	}
	if got := readTCPCounters(""); got != (tcpCounters{}) {
		t.Errorf("readTCPCounters of nothing = %+v", got)
	}
}

func TestDisturbed(t *testing.T) {
	for name, row := range map[string]Row{
		"other processes":  {OtherCPUCores: 1.1},
		"page cache":       {CacheDrops: 1},
		"TCP memory limit": {TCPPressures: 1},
	} {
		if !row.disturbed() {
			t.Errorf("%s: not disturbed", name)
		}
	}
	// These may be the proxy's own doing, so they are reported and count.
	if calm := (&Row{OtherCPUCores: 0.9, TCPTimeouts: 3, ListenOverflows: 2}); calm.disturbed() {
		t.Error("a retransmission alone discards the run")
	}
}
