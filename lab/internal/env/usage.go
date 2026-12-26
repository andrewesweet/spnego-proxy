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

	cpuData, err := os.ReadFile(filepath.Join(p.cgroupPath, "cpu.stat"))
	if err != nil {
		return u, err
	}
	for _, line := range strings.Split(string(cpuData), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "usage_usec" {
			usec, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return u, err
			}
			u.CPU = time.Duration(usec) * time.Microsecond
			break
		}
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
