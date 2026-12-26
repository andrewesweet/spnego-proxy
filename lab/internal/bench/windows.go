package bench

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

const (
	windowsPowerShellPath = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
	windowsFreeWarnBytes  = 500 << 20
)

const windowsScript = `
$ProgressPreference = 'SilentlyContinue'
$ok = $false
for ($attempt = 0; $attempt -lt 3 -and -not $ok; $attempt++) {
  try {
    Add-Type -TypeDefinition @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;

public static class WinLoadSampler
{
    static Dictionary<int, long> prev = new Dictionary<int, long>();
    static PerformanceCounter avail = null;
    static long lastMs = 0;
    static bool initialized = false;

    static InstanceDataCollection Find(InstanceDataCollectionCollection data, string name)
    {
        foreach (string k in data.Keys) {
            if (string.Equals(k, name, StringComparison.OrdinalIgnoreCase)) return data[k];
        }
        return null;
    }

    public static string Sample()
    {
        if (!initialized) {
            avail = new PerformanceCounter("Memory", "Available Bytes");
            initialized = true;
        }
        var cat = new PerformanceCounterCategory("Process");
        var data = cat.ReadCategory();
        var pct = Find(data, "% Processor Time");
        var pids = Find(data, "ID Process");
        int self = Process.GetCurrentProcess().Id;
        long other = 0, vm = 0, selfTicks = 0;
        var cur = new Dictionary<int, long>();
        if (pct != null && pids != null) {
            foreach (DictionaryEntry e in pct) {
                string name = (string)e.Key;
                if (!pids.Contains(name)) continue;
                long raw = ((InstanceData)e.Value).Sample.RawValue;
                int pid = (int)pids[name].Sample.RawValue;
                long delta;
                long old;
                if (prev.TryGetValue(pid, out old)) {
                    delta = raw - old;
                    if (delta < 0) delta = 0;
                } else {
                    delta = raw;
                }
                cur[pid] = raw;
                string lower = name.ToLowerInvariant();
                if (lower == "idle" || lower == "_total") continue;
                if (lower == "vmmem" || lower == "vmmemwsl" || lower.StartsWith("vmmemwsl#") || lower.StartsWith("vmmem#")) {
                    vm += delta;
                } else if (pid == self) {
                    selfTicks += delta;
                } else {
                    other += delta;
                }
            }
        }
        prev = cur;
        long nowMs = (long)(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        long interval = lastMs == 0 ? 0 : nowMs - lastMs;
        lastMs = nowMs;
        double freeBytes = 0;
        try { freeBytes = avail.NextValue(); } catch {}
        if (freeBytes < 0) freeBytes = 0;
        return string.Format(CultureInfo.InvariantCulture, "WINLOAD {0} {1} {2} {3} {4} {5}",
            nowMs, interval, other, vm, selfTicks, (long)freeBytes);
    }
}
'@ -ErrorAction Stop
    $ok = $true
  } catch {
    Start-Sleep -Milliseconds 500
  }
}
if (-not $ok) {
  [Console]::Error.WriteLine("WINERR add-type failed")
  exit 1
}
while ($true) {
  $line = [WinLoadSampler]::Sample()
  [Console]::Out.WriteLine($line)
  [Console]::Out.Flush()
  Start-Sleep -Milliseconds 1000
}
`

type winReading struct {
	at          time.Time
	timestampMs int64
	interval    time.Duration
	otherTicks  int64
	vmTicks     int64
	selfTicks   int64
	freeBytes   int64
}

func parseWinLine(line string) (winReading, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) != 7 || fields[0] != "WINLOAD" {
		return winReading{}, errors.New("winload: malformed line")
	}
	var vals [6]int64
	for i := range vals {
		v, err := strconv.ParseInt(fields[i+1], 10, 64)
		if err != nil {
			return winReading{}, fmt.Errorf("winload: field %d: %w", i+1, err)
		}
		if v < 0 && i != 0 && i != 5 {
			return winReading{}, fmt.Errorf("winload: negative field %d", i+1)
		}
		vals[i] = v
	}
	if vals[1] < 0 {
		return winReading{}, errors.New("winload: negative interval")
	}
	if vals[5] < 0 {
		return winReading{}, errors.New("winload: negative free memory")
	}
	return winReading{
		timestampMs: vals[0],
		interval:    time.Duration(vals[1]) * time.Millisecond,
		otherTicks:  vals[2],
		vmTicks:     vals[3],
		selfTicks:   vals[4],
		freeBytes:   vals[5],
	}, nil
}

func encodePowerShell(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[2*i:], v)
	}
	return base64.StdEncoding.EncodeToString(b)
}

type winSampler struct {
	cmd       *exec.Cmd
	cancel    context.CancelFunc
	startedAt time.Time

	mu       sync.Mutex
	readings []winReading
	closed   bool
	update   chan struct{}
	done     chan struct{}
	waitErr  error
	stderr   bytes.Buffer
}

func startWindowsSampler(ctx context.Context) (*winSampler, string) {
	if st, err := os.Stat(windowsPowerShellPath); err != nil || st.IsDir() {
		return nil, "powershell.exe absent"
	}
	sctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(sctx, windowsPowerShellPath,
		"-NoLogo", "-NoProfile", "-NonInteractive",
		"-EncodedCommand", encodePowerShell(windowsScript))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, "powershell.exe stdout: " + err.Error()
	}
	s := &winSampler{
		cmd:       cmd,
		cancel:    cancel,
		startedAt: time.Now(),
		update:    make(chan struct{}),
		done:      make(chan struct{}),
	}
	cmd.Stderr = &s.stderr
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, "powershell.exe did not start: " + err.Error()
	}
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 4096), 64*1024)
		for sc.Scan() {
			r, perr := parseWinLine(sc.Text())
			if perr != nil {
				continue
			}
			r.at = time.Now()
			s.mu.Lock()
			s.readings = append(s.readings, r)
			close(s.update)
			s.update = make(chan struct{})
			s.mu.Unlock()
		}
	}()
	go func() {
		s.waitErr = cmd.Wait()
		s.mu.Lock()
		s.closed = true
		close(s.update)
		s.update = make(chan struct{})
		s.mu.Unlock()
		close(s.done)
	}()
	deadline := time.After(30 * time.Second)
	for {
		s.mu.Lock()
		ready := false
		for _, r := range s.readings {
			if r.interval > 0 {
				ready = true
				break
			}
		}
		closed := s.closed
		wait := s.update
		s.mu.Unlock()
		if ready {
			return s, ""
		}
		if closed {
			s.cancel()
			note := "powershell.exe exited before sampling"
			if msg := strings.TrimSpace(s.stderr.String()); msg != "" {
				if len(msg) > 240 {
					msg = msg[:240]
				}
				note += ": " + msg
			}
			return nil, note
		}
		select {
		case <-wait:
		case <-deadline:
			s.stop()
			return nil, "powershell.exe produced no samples"
		case <-ctx.Done():
			s.stop()
			return nil, "sampler cancelled"
		}
	}
}

func (s *winSampler) stop() {
	if s == nil {
		return
	}
	select {
	case <-s.done:
		return
	default:
	}
	s.cancel()
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
	}
}

func (s *winSampler) waitCover(ctx context.Context, t1 time.Time, timeout time.Duration) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		ready := false
		if len(s.readings) > 0 {
			last := s.readings[len(s.readings)-1]
			ready = last.interval > 0 && !last.at.Before(t1)
		}
		closed := s.closed
		wait := s.update
		s.mu.Unlock()
		if ready || closed {
			return
		}
		select {
		case <-wait:
		case <-deadline.C:
			return
		case <-ctx.Done():
			return
		}
	}
}

type windowsMetrics struct {
	otherCores float64
	minFree    int64
	samplerCPU float64
}

type windowsReport struct {
	Watched     bool
	Note        string
	SamplerCPU  float64
	SamplerWall time.Duration
}

func aggregateWin(readings []winReading, t0, t1 time.Time) windowsMetrics {
	var out windowsMetrics
	if !t1.After(t0) {
		return out
	}
	dur := t1.Sub(t0).Seconds()
	var otherSeconds, samplerSeconds float64
	for _, r := range readings {
		if r.interval <= 0 {
			continue
		}
		start := r.at.Add(-r.interval)
		lo := start
		if t0.After(lo) {
			lo = t0
		}
		hi := r.at
		if t1.Before(hi) {
			hi = t1
		}
		overlap := hi.Sub(lo)
		if overlap <= 0 {
			continue
		}
		frac := float64(overlap) / float64(r.interval)
		otherSeconds += float64(r.otherTicks) / 1e7 * frac
		samplerSeconds += float64(r.selfTicks) / 1e7 * frac
		if r.freeBytes >= 0 && (out.minFree == 0 || r.freeBytes < out.minFree) {
			out.minFree = r.freeBytes
		}
	}
	if dur > 0 {
		out.otherCores = otherSeconds / dur
	}
	out.samplerCPU = samplerSeconds
	return out
}

func (s *winSampler) sample(ctx context.Context, t0, t1 time.Time) windowsMetrics {
	if s == nil {
		return windowsMetrics{}
	}
	s.waitCover(ctx, t1, 2*time.Second)
	s.mu.Lock()
	readings := append([]winReading(nil), s.readings...)
	s.mu.Unlock()
	return aggregateWin(readings, t0, t1)
}

func (s *winSampler) totalCPU() (float64, time.Duration) {
	if s == nil {
		return 0, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var ticks int64
	for _, r := range s.readings {
		ticks += r.selfTicks
	}
	wall := time.Since(s.startedAt)
	if wall < 0 {
		wall = 0
	}
	return float64(ticks) / 1e7, wall
}
