package env

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Usage is a snapshot of the proxy's whole process tree.
type Usage struct {
	CPU         time.Duration
	CgroupBytes int64
	CgroupPeak  int64
	RSS         int64
	PSS         int64
	Threads     int
	FDs         int
}

// Usage reads CPU from the scope's cpu.stat, memory from cgroup memory.current
// and memory.peak, and PSS/RSS/threads/FDs from every process in the scope.
func (p *Proxy) Usage() (Usage, error) {
	var u Usage
	if p.cgroupPath == "" {
		return u, errors.New("proxy has no cgroup")
	}
	if _, err := os.Stat(p.cgroupPath); err != nil {
		return u, fmt.Errorf("cgroup unavailable: %w", err)
	}
	if v, err := readIntFile(filepath.Join(p.cgroupPath, "memory.current")); err == nil {
		u.CgroupBytes = v
	} else {
		return u, err
	}
	u.CgroupPeak, _ = readIntFile(filepath.Join(p.cgroupPath, "memory.peak"))

	var err error
	if u.CPU, err = p.CPU(); err != nil {
		return u, err
	}

	for _, pid := range readCgroupProcs(p.cgroupPath) {
		rss, pss := smapsRollup(pid)
		u.RSS += rss
		u.PSS += pss
		u.Threads += procThreads(pid)
		u.FDs += procFDs(pid)
	}
	return u, nil
}

// CPU reads what the proxy has used so far, and nothing else. Usage also walks the
// memory of the proxy, which costs time in the middle of a run.
func (p *Proxy) CPU() (time.Duration, error) {
	data, err := os.ReadFile(filepath.Join(p.cgroupPath, "cpu.stat"))
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if text, ok := strings.CutPrefix(line, "usage_usec "); ok {
			usec, err := strconv.ParseInt(text, 10, 64)
			return time.Duration(usec) * time.Microsecond, err
		}
	}
	return 0, errors.New("cpu.stat has no usage_usec")
}

func readIntFile(path string) (int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(data))
	if s == "max" {
		return 0, nil
	}
	return strconv.ParseInt(s, 10, 64)
}

func smapsRollup(pid int) (rss, pss int64) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/smaps_rollup", pid))
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "Rss:":
			v, _ := strconv.ParseInt(fields[1], 10, 64)
			rss += v * 1024
		case "Pss:":
			v, _ := strconv.ParseInt(fields[1], 10, 64)
			pss += v * 1024
		}
	}
	return rss, pss
}

func procThreads(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "Threads:"); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(rest))
			return n
		}
	}
	return 0
}

func procFDs(pid int) int {
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return 0
	}
	return len(entries)
}

// ProcessCPUSeconds reads user plus system CPU for a process from /proc.
func ProcessCPUSeconds(pid int) (float64, error) {
	if pid <= 0 {
		return 0, errors.New("invalid pid")
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	s := string(data)
	end := strings.LastIndexByte(s, ')')
	if end < 0 || end+2 >= len(s) {
		return 0, errors.New("malformed process stat")
	}
	fields := strings.Fields(s[end+1:])
	if len(fields) < 15 {
		return 0, errors.New("short process stat")
	}
	var ticks int64
	for _, i := range []int{11, 12, 13, 14} { // utime, stime, cutime, cstime
		n, err := strconv.ParseInt(fields[i], 10, 64)
		if err != nil {
			return 0, err
		}
		ticks += n
	}
	return float64(ticks) / 100.0, nil
}
