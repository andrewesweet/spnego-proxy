package bench

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// userHZ is the tick rate of /proc/<pid>/stat on x86-64 Linux.
const userHZ = 100

type otherCPUSample struct {
	ticks int64
	busy  int64
	drops int64
	freed int64
	tcp   tcpCounters
	at    time.Time
}

type procStat struct {
	ppid  int
	ticks int64 // own time plus reaped children
}

// Network softirq work appears in the machine total but not always in a process, so this adds processes instead of subtracting.
func sampleOtherCPU() otherCPUSample {
	return otherCPUSample{ticks: otherTicks(readProcs(), os.Getpid()), busy: busyTicks(), drops: cacheDrops(readFile("/proc/vmstat")), freed: reclaimedPages(readFile(sharedMemoryStat)), tcp: readTCPCounters(readFile("/proc/net/netstat")), at: time.Now()}
}

func labCPUSeconds(start, end otherCPUSample) float64 {
	return max(0, float64((end.busy-start.busy)-(end.ticks-start.ticks))/userHZ)
}

func systemCPUSeconds(start, end otherCPUSample) float64 {
	return max(0, float64(end.busy-start.busy)/userHZ)
}

const sharedMemoryStat = "/sys/fs/cgroup/user.slice/memory.stat"

// 16 MiB; the host's timer reclaims 100 MiB or more at a time, stalling proxies up to 0.7 s.
const maxReclaimedPages = 4096

func cacheDrops(vmstat string) int64 { return counter(vmstat, "drop_pagecache ") }

// Kernel accounting for memory.reclaim appears as pgsteal_direct in memory.stat, not /proc/vmstat.
func reclaimedPages(memoryStat string) int64 { return counter(memoryStat, "pgsteal_direct ") }

func counter(text, name string) int64 {
	for line := range strings.Lines(text) {
		if v, ok := strings.CutPrefix(line, name); ok {
			n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return n
		}
	}
	return 0
}

// TCP counters cover the whole network namespace, including other programs.
type tcpCounters struct {
	pressures int64 // TCP reached its memory limit, dropping segments
	timeouts  int64 // retransmission timeouts, each a pause of 200 ms or more
	overflows int64 // connections refused because a listener's queue was full
}

func readTCPCounters(netstat string) tcpCounters {
	var names []string
	for line := range strings.Lines(netstat) {
		rest, ok := strings.CutPrefix(line, "TcpExt: ")
		if !ok {
			continue
		}
		if names == nil {
			names = strings.Fields(rest)
			continue
		}
		var c tcpCounters
		var opening int64
		for i, v := range strings.Fields(rest) {
			if i >= len(names) {
				break
			}
			n, _ := strconv.ParseInt(v, 10, 64)
			switch names[i] {
			case "TCPMemoryPressures":
				c.pressures = n
			case "TCPTimeouts":
				c.timeouts = n
			case "TCPSynRetrans":
				opening = n
			case "ListenOverflows":
				c.overflows = n
			}
		}
		// TCPTimeouts also counts each retry to open a connection.
		// A proxy that drops an opening shows up in ListenOverflows instead.
		c.timeouts -= opening
		return c
	}
	return tcpCounters{}
}

func readFile(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}

func busyTicks() int64 {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	line, _, _ := strings.Cut(string(data), "\n")
	f := strings.Fields(line)
	if len(f) < 9 {
		return 0
	}
	var busy int64
	for i, v := range f[1:9] { // user nice system idle iowait irq softirq steal
		if i == 3 || i == 4 {
			continue
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		busy += n
	}
	return busy
}

func otherCores(start, end otherCPUSample) float64 {
	elapsed := end.at.Sub(start.at).Seconds()
	if elapsed <= 0 || end.ticks <= start.ticks {
		return 0
	}
	return float64(end.ticks-start.ticks) / userHZ / elapsed
}

// Counting reaped children keeps the sum steady when a process exits.
func otherTicks(procs map[int]procStat, self int) int64 {
	var sum int64
	for pid, p := range procs {
		if !descends(procs, pid, self) && !descends(procs, pid, 2) {
			sum += p.ticks
		}
	}
	return sum
}

func descends(procs map[int]procStat, pid, ancestor int) bool {
	for range len(procs) + 1 {
		if pid == ancestor {
			return true
		}
		p, ok := procs[pid]
		if !ok {
			return false
		}
		pid = p.ppid
	}
	return false
}

func readProcs() map[int]procStat {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	procs := make(map[int]procStat, len(entries))
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		if p, ok := parseProcStat(string(data)); ok {
			procs[pid] = p
		}
	}
	return procs
}

func parseProcStat(line string) (procStat, bool) {
	// The command name may hold spaces and brackets; fields restart after the last ')'.
	i := strings.LastIndexByte(line, ')')
	if i < 0 {
		return procStat{}, false
	}
	f := strings.Fields(line[i+1:])
	if len(f) < 15 {
		return procStat{}, false
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil {
		return procStat{}, false
	}
	p := procStat{ppid: ppid}
	for _, v := range f[11:15] { // utime, stime, cutime, cstime
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return procStat{}, false
		}
		p.ticks += n
	}
	return p, true
}
