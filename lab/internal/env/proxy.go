package env

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Limits are the cgroup resources given to a contestant process.
type Limits struct {
	CPUs      string // cpuset list such as "0,2"; "" means no pin
	CPUQuota  int    // in percent of one CPU; 0 means no limit
	MemoryMax string // cgroup memory.max value
	TasksMax  int
	Workers   int
}

// Proxy is a started contestant process. Addr and PID are exported; the rest
// tracks its scope, output and exit state.
type Proxy struct {
	Addr string
	PID  int

	port       int
	cmd        *exec.Cmd
	unit       string
	cgroupPath string
	output     *syncBuffer
	waitDone   chan struct{}
	watchStop  chan struct{}
	exitCode   int
	waitErr    error

	guardianW    *os.File
	guardianCmd  *exec.Cmd
	guardianDone chan struct{}

	stopOnce sync.Once
	stopErr  error
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.b.Bytes()...)
}

var unitSeq atomic.Uint64

func newUnit(prefix string) string {
	var r [6]byte
	if _, err := rand.Read(r[:]); err != nil {
		return fmt.Sprintf("%s-%d-%d", prefix, os.Getpid(), unitSeq.Add(1))
	}
	return fmt.Sprintf("%s-%d-%s", prefix, os.Getpid(), hex.EncodeToString(r[:]))
}

var (
	cpusetProbeOnce sync.Once
	cpusetProbeOK   bool
)

func cpusetTakesEffect() bool {
	cpusetProbeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		unit := newUnit("lab-probe")
		cmd := exec.CommandContext(ctx, "systemd-run",
			"--user", "--scope", "--quiet", "--collect", "--no-ask-password",
			"--expand-environment=no", "--unit="+unit,
			"-p", "AllowedCPUs=0",
			"--", "sh", "-c", "grep Cpus_allowed_list /proc/self/status")
		out, err := cmd.CombinedOutput()
		if err != nil {
			cpusetProbeOK = false
			return
		}
		for _, line := range strings.Split(string(out), "\n") {
			rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Cpus_allowed_list:")
			if !ok {
				continue
			}
			got, err := parseCPUList(strings.TrimSpace(rest))
			if err != nil {
				return
			}
			cpusetProbeOK = len(got) == 1 && got[0] == 0
			return
		}
	})
	return cpusetProbeOK
}

func parseCPUList(s string) ([]int, error) {
	if s == "" {
		return nil, errors.New("empty CPU list")
	}
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("bad CPU list %q", s)
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, err := strconv.Atoi(strings.TrimSpace(lo))
			if err != nil {
				return nil, fmt.Errorf("bad CPU list %q", s)
			}
			b, err := strconv.Atoi(strings.TrimSpace(hi))
			if err != nil || b < a || b-a > 4096 {
				return nil, fmt.Errorf("bad CPU list %q", s)
			}
			for i := a; i <= b; i++ {
				out = append(out, i)
			}
		} else {
			a, err := strconv.Atoi(part)
			if err != nil || a < 0 {
				return nil, fmt.Errorf("bad CPU list %q", s)
			}
			out = append(out, a)
		}
	}
	return out, nil
}

func sameCPUs(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	am := make(map[int]bool, len(a))
	for _, v := range a {
		am[v] = true
	}
	if len(am) != len(a) {
		return false
	}
	bm := make(map[int]bool, len(b))
	for _, v := range b {
		bm[v] = true
	}
	if len(bm) != len(b) {
		return false
	}
	for v := range am {
		if !bm[v] {
			return false
		}
	}
	return true
}

func procCPUs(pid int) ([]int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		rest, ok := strings.CutPrefix(line, "Cpus_allowed_list:")
		if ok {
			return parseCPUList(strings.TrimSpace(rest))
		}
	}
	return nil, errors.New("Cpus_allowed_list not found")
}

// StartProxy starts bin in its own user cgroup scope on a free loopback port,
// with the Kerberos login flags filled in and NO_PROXY/no_proxy removed. It
// waits until the proxy accepts TCP connections.
func StartProxy(ctx context.Context, bin string, k *KDC, upstream string, l Limits, extra ...string) (*Proxy, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if k == nil {
		return nil, errors.New("nil KDC")
	}
	port, err := FreePort()
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			releasePort(port)
		}
	}()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	unit := newUnit("lab-proxy")

	tasksMax := l.TasksMax
	if tasksMax <= 0 {
		tasksMax = 4096
	}
	memMax := l.MemoryMax
	if memMax == "" {
		memMax = "4G"
	}

	args := []string{
		"--user", "--scope", "--quiet", "--collect", "--no-ask-password",
		"--expand-environment=no", "--unit=" + unit,
		"-p", "MemoryAccounting=yes",
		"-p", "CPUAccounting=yes",
		"-p", "TasksMax=" + strconv.Itoa(tasksMax),
		"-p", "MemoryMax=" + memMax,
	}
	if l.CPUs != "" {
		if _, err := parseCPUList(l.CPUs); err != nil {
			return nil, err
		}
		args = append(args, "-p", "AllowedCPUs="+l.CPUs)
	}
	if l.CPUQuota > 0 {
		args = append(args, "-p", fmt.Sprintf("CPUQuota=%d%%", l.CPUQuota))
	}
	args = append(args, "--")
	if l.CPUs != "" && !cpusetTakesEffect() {
		taskset, err := exec.LookPath("taskset")
		if err != nil {
			return nil, fmt.Errorf("AllowedCPUs is not effective and taskset is missing: %w", err)
		}
		args = append(args, taskset, "-c", l.CPUs)
	}
	args = append(args, proxyArgs(bin, addr, upstream, k)...)
	args = append(args, extra...)

	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "NO_PROXY", "no_proxy":
			continue
		}
		env = append(env, kv)
	}
	for name, value := range envFromContext(ctx, l) {
		if name == "NO_PROXY" || name == "no_proxy" {
			continue
		}
		replaced := false
		for i, kv := range env {
			if strings.HasPrefix(kv, name+"=") {
				env[i] = name + "=" + value
				replaced = true
				break
			}
		}
		if !replaced {
			env = append(env, name+"="+value)
		}
	}

	cmd := exec.Command("systemd-run", args...)
	cmd.Env = env
	outBuf := &syncBuffer{}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start systemd-run: %w", err)
	}
	started = true // Stop owns the reservation from here.
	p := &Proxy{
		port:      port,
		Addr:      addr,
		PID:       cmd.Process.Pid,
		cmd:       cmd,
		unit:      unit,
		output:    outBuf,
		waitDone:  make(chan struct{}),
		watchStop: make(chan struct{}),
	}
	go func() {
		err := cmd.Wait()
		if err == nil {
			p.exitCode = 0
		} else if ee, ok := err.(*exec.ExitError); ok {
			p.exitCode = ee.ExitCode()
		} else {
			p.exitCode = -1
		}
		p.waitErr = err
		close(p.waitDone)
	}()

	fail := func(err error) (*Proxy, error) {
		_ = p.Stop()
		if code, waitErr := p.Wait(0); code == 1 && waitErr != nil {
			err = errors.Join(err, waitErr)
		}
		msg := strings.TrimSpace(string(outBuf.Bytes()))
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}

	cg, err := waitCgroup(p, unit, 5*time.Second)
	if err != nil {
		return fail(err)
	}
	p.cgroupPath = cg
	if err := p.startGuardian(cg); err != nil {
		return fail(err)
	}

	if l.CPUs != "" {
		want, _ := parseCPUList(l.CPUs)
		if err := waitPinned(p, want, 3*time.Second); err != nil {
			return fail(err)
		}
	}

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-p.waitDone:
			return fail(errors.New("proxy exited before listening"))
		case <-ctx.Done():
			return fail(ctx.Err())
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			go func() {
				select {
				case <-ctx.Done():
					_ = p.Stop()
				case <-p.watchStop:
				}
			}()
			return p, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fail(errors.New("proxy did not accept connections"))
}

func waitCgroup(p *Proxy, unit string, timeout time.Duration) (string, error) {
	suffix := "/" + unit + ".scope"
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-p.waitDone:
			return "", errors.New("process exited before entering its scope")
		default:
		}
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", p.PID))
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				_, path, ok := strings.Cut(line, "::")
				if ok && strings.HasSuffix(strings.TrimSpace(path), suffix) {
					return filepath.Join("/sys/fs/cgroup", strings.TrimSpace(path)), nil
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	return "", errors.New("process did not enter a systemd scope")
}

func waitPinned(p *Proxy, want []int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last []int
	for time.Now().Before(deadline) {
		select {
		case <-p.waitDone:
			return errors.New("process exited before CPU pinning could be verified")
		default:
		}
		got, err := procCPUs(p.PID)
		if err == nil {
			last = got
			if sameCPUs(got, want) {
				return nil
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	return fmt.Errorf("CPU pinning not effective: want %v, got Cpus_allowed_list %v", want, last)
}

// startGuardian launches a small shell outside the scope that listens on a
// pipe held by the parent process. When the parent dies the pipe hits EOF and
// the guardian kills the whole scope, covering children of the proxy process.
func (p *Proxy) startGuardian(cg string) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	const script = `while read -r _; do :; done
p="$1"
printf 1 > "$p/cgroup.kill" 2>/dev/null
for i in 1 2 3 4 5 6 7 8 9 10; do
  [ -d "$p" ] || break
  kill -9 $(cat "$p/cgroup.procs" 2>/dev/null) 2>/dev/null
  sleep 0.02
done`
	cmd := exec.Command("/bin/sh", "-c", script, "sh", cg)
	cmd.Stdin = r
	if err := cmd.Start(); err != nil {
		r.Close()
		w.Close()
		return fmt.Errorf("start scope guardian: %w", err)
	}
	_ = r.Close()
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	p.guardianW = w
	p.guardianCmd = cmd
	p.guardianDone = done
	return nil
}

// Stderr returns everything the process has logged so far.
func (p *Proxy) Stderr() []byte { return p.output.Bytes() }

// OutputFrom returns the output from byte n on, so that a caller can follow it.
func (p *Proxy) OutputFrom(n int) []byte {
	p.output.mu.Lock()
	defer p.output.mu.Unlock()
	return bytes.Clone(p.output.b.Bytes()[min(n, p.output.b.Len()):])
}

// Signal sends a signal to the proxy process.
func (p *Proxy) Signal(sig os.Signal) error {
	if p.cmd == nil || p.cmd.Process == nil {
		return os.ErrProcessDone
	}
	s, ok := sig.(syscall.Signal)
	if !ok {
		return fmt.Errorf("unsupported signal %v", sig)
	}
	return syscall.Kill(p.PID, s)
}

// Wait waits up to timeout for the process to exit and returns its exit code.
func (p *Proxy) Wait(timeout time.Duration) (int, error) {
	if timeout <= 0 {
		select {
		case <-p.waitDone:
			return p.exitCode, p.waitErr
		default:
			return -1, errors.New("proxy still running")
		}
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-p.waitDone:
		return p.exitCode, p.waitErr
	case <-t.C:
		return -1, fmt.Errorf("proxy still running after %s", timeout)
	}
}

// Stop kills the whole scope (process tree) and waits for it to exit. Safe to
// call more than once and from a context watcher.
func (p *Proxy) Stop() error {
	p.stopOnce.Do(func() {
		if p.watchStop != nil {
			close(p.watchStop)
		}
		if p.cgroupPath != "" {
			_ = os.WriteFile(filepath.Join(p.cgroupPath, "cgroup.kill"), []byte("1"), 0o200)
		}
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		if p.waitDone != nil {
			select {
			case <-p.waitDone:
			case <-time.After(5 * time.Second):
				p.stopErr = errors.New("proxy did not exit after kill")
			}
		}
		if p.cgroupPath != "" {
			for i := 0; i < 100; i++ {
				pids := readCgroupProcs(p.cgroupPath)
				if len(pids) == 0 {
					break
				}
				for _, pid := range pids {
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if pids := readCgroupProcs(p.cgroupPath); len(pids) > 0 && p.stopErr == nil {
				p.stopErr = fmt.Errorf("processes remain in scope %s: %v", p.unit, pids)
			}
		}
		if p.guardianW != nil {
			_ = p.guardianW.Close()
		}
		if p.guardianDone != nil {
			select {
			case <-p.guardianDone:
			case <-time.After(2 * time.Second):
				if p.guardianCmd != nil && p.guardianCmd.Process != nil {
					_ = p.guardianCmd.Process.Kill()
				}
				<-p.guardianDone
			}
		}
		if p.stopErr == nil {
			releasePort(p.port)
		}
	})
	return p.stopErr
}

func readCgroupProcs(cg string) []int {
	data, err := os.ReadFile(filepath.Join(cg, "cgroup.procs"))
	if err != nil {
		return nil
	}
	var pids []int
	for _, f := range strings.Fields(string(data)) {
		if pid, err := strconv.Atoi(f); err == nil {
			pids = append(pids, pid)
		}
	}
	return pids
}
