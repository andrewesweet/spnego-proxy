package bench

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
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

// Our own children must not count and an unrelated burner must.
func TestOtherCoresSeesOnlyOutsiders(t *testing.T) {
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid missing")
	}
	const loop = "while :; do :; done"
	measure := func() float64 {
		a := sampleOtherCPU()
		time.Sleep(time.Second)
		return otherCores(a, sampleOtherCPU())
	}
	base := measure()
	if base > maxOtherCores {
		t.Skipf("shared host already busy: %.2f other cores", base)
	}

	child := exec.Command("sh", "-c", loop)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	withChild := measure()
	_ = child.Process.Kill()
	_ = child.Wait()

	// The inner shell exits at once, so its burner is adopted by init.
	out, err := exec.Command("sh", "-c", "setsid timeout 5 sh -c '"+loop+"' >/dev/null 2>&1 & echo $!").Output()
	if err != nil {
		t.Fatal(err)
	}
	var pid int
	for _, c := range out {
		if c >= '0' && c <= '9' {
			pid = pid*10 + int(c-'0')
		}
	}
	defer func() { _ = syscall.Kill(-pid, syscall.SIGKILL) }()
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err != nil {
		t.Fatalf("burner %d not running: %v", pid, err)
	}
	withOutsider := measure()

	t.Logf("base %.2f, own child %.2f, outsider %.2f", base, withChild, withOutsider)
	if withChild > base+0.5 {
		t.Errorf("own child counted as an outsider: %.2f against %.2f", withChild, base)
	}
	if withOutsider < base+0.5 {
		t.Errorf("outside burner missed: %.2f against %.2f", withOutsider, base)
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
