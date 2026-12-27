package contract

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

const (
	idleCPUTunnels       = 200
	idleCPUWindow        = 5 * time.Second
	idleCPUWindowSeconds = float64(idleCPUWindow) / float64(time.Second)
	idleCPUCoreShare     = 0.02
	idleCPUBudgetSeconds = idleCPUWindowSeconds * idleCPUCoreShare
	idleCPUTickSeconds   = 0.01 // env.ProcessCPUSeconds reports /proc ticks at 100 Hz.
	idleCPUSettle        = 200 * time.Millisecond
	idleCPUWindowSlack   = 400 * time.Millisecond
	idleCPULivenessWait  = 3 * time.Second
	idleCPUWorkers       = 32
	idleCPUFDMargin      = 32
)

func init() {
	registerCoded(CodedCase{
		ID:        "idle-tunnel-cpu",
		Catalogue: "FEAT-RULE-61",
		Parallel:  false,
		Catches:   "spends 2% of a core or more holding 200 idle CONNECT tunnels for 5s, or does not keep them usable",
		Run:       runIdleTunnelCPU,
	})
}

// idleCPUSample is the evidence used to judge one idle-tunnel CPU window.
type idleCPUSample struct {
	Tunnels        int
	Elapsed        time.Duration
	CPUStart       float64
	CPUEnd         float64
	CPUs           int
	RunnableBefore int
	RunnableAfter  int
	FDHeadroom     int
}

func idleCPURequiredFDHeadroom() int {
	return 2*idleCPUTunnels + idleCPUFDMargin
}

func judgeIdleTunnelCPU(s idleCPUSample) error {
	if s.Tunnels != idleCPUTunnels {
		return notMeasured("sample has %d idle tunnels, want %d", s.Tunnels, idleCPUTunnels)
	}
	if need := idleCPURequiredFDHeadroom(); s.FDHeadroom < need {
		return notMeasured("limited descriptors: %d free in the weakest process, need at least %d for %d tunnels", s.FDHeadroom, need, idleCPUTunnels)
	}
	if s.Elapsed < idleCPUWindow {
		return notMeasured("idle window was %s, shorter than %s", s.Elapsed.Round(time.Millisecond), idleCPUWindow)
	}
	if s.Elapsed > idleCPUWindow+idleCPUWindowSlack {
		return notMeasured("scheduler overloaded: the %s idle window took %s", idleCPUWindow, s.Elapsed.Round(time.Millisecond))
	}
	if s.CPUs <= 0 {
		return notMeasured("cannot judge scheduler load with %d CPUs", s.CPUs)
	}
	loadLimit := 2 * s.CPUs
	if s.RunnableBefore > loadLimit || s.RunnableAfter > loadLimit {
		return notMeasured("scheduler overloaded: %d and %d runnable for %d CPUs", s.RunnableBefore, s.RunnableAfter, s.CPUs)
	}
	if math.IsNaN(s.CPUStart) || math.IsInf(s.CPUStart, 0) || math.IsNaN(s.CPUEnd) || math.IsInf(s.CPUEnd, 0) {
		return notMeasured("CPU sample is not finite: %v to %v", s.CPUStart, s.CPUEnd)
	}
	delta := s.CPUEnd - s.CPUStart
	if delta < 0 {
		return notMeasured("CPU counter went backwards from %.2f s to %.2f s", s.CPUStart, s.CPUEnd)
	}
	rawTicks := delta / idleCPUTickSeconds
	ticks := int(math.Round(rawTicks))
	if math.Abs(rawTicks-float64(ticks)) > 1e-6 {
		return notMeasured("CPU change %.4f s is not a whole number of %s ticks", delta, time.Duration(idleCPUTickSeconds*float64(time.Second)))
	}
	budgetTicks := int(math.Round(idleCPUBudgetSeconds / idleCPUTickSeconds))
	// User and system time are rounded separately. Allow a tick for each
	// change. A late wake must not charge extra wall time as idle cost.
	switch {
	case float64(ticks-2)*idleCPUTickSeconds >= s.Elapsed.Seconds()*idleCPUCoreShare:
		return fmt.Errorf("200 idle CONNECT tunnels used %.2f s of CPU in %s, want less than %.2f s (2%% of a core for %s)",
			delta, s.Elapsed.Round(time.Millisecond), idleCPUBudgetSeconds, idleCPUWindow)
	case ticks >= budgetTicks-2:
		return notMeasured("CPU tick ambiguity: %d ticks (%.2f s) is within clock resolution of the %.2f s limit",
			ticks, delta, idleCPUBudgetSeconds)
	}
	return nil
}

func idleCPUFDHeadroom(soft uint64, open int) int {
	const cap = 1 << 20
	if open < 0 {
		return 0
	}
	if soft == ^uint64(0) || soft > uint64(cap) {
		return cap
	}
	if soft <= uint64(open) {
		return 0
	}
	return int(soft) - open
}

func idleCPUDescriptorHeadroom(proxyPID int) (int, error) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0, notMeasured("read descriptor limit: %w", err)
	}
	ownOpen, err := countFDs(os.Getpid())
	if err != nil {
		return 0, notMeasured("count harness descriptors: %w", err)
	}
	proxyLimit, err := procFDLimit(proxyPID)
	if err != nil {
		return 0, notMeasured("read proxy descriptor limit: %w", err)
	}
	proxyOpen, err := countFDs(proxyPID)
	if err != nil {
		return 0, notMeasured("count proxy descriptors: %w", err)
	}
	return min(idleCPUFDHeadroom(rl.Cur, ownOpen), idleCPUFDHeadroom(uint64(proxyLimit), proxyOpen)), nil
}

func idleCPURunnableCount() (int, error) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 4 {
		return 0, errors.New("short load average line")
	}
	running, _, ok := strings.Cut(fields[3], "/")
	if !ok {
		return 0, fmt.Errorf("bad runnable field %q", fields[3])
	}
	n, err := strconv.Atoi(running)
	if err != nil {
		return 0, fmt.Errorf("bad runnable field %q: %w", fields[3], err)
	}
	return n, nil
}

type idleCPUTunnel struct {
	conn net.Conn
	br   *bufio.Reader
}

func idleCPUOpenTunnel(ctx context.Context, proxyAddr, target string) (idleCPUTunnel, error) {
	if err := ctx.Err(); err != nil {
		return idleCPUTunnel{}, err
	}
	conn, err := ptDialProxy(ctx, proxyAddr)
	if err != nil {
		return idleCPUTunnel{}, fmt.Errorf("dial proxy: %w", err)
	}
	resp, br, err := ptOpenTunnel(conn, target)
	if err != nil {
		_ = conn.Close()
		return idleCPUTunnel{}, err
	}
	if resp.StatusCode != 200 {
		_ = conn.Close()
		return idleCPUTunnel{}, fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	return idleCPUTunnel{conn: conn, br: br}, nil
}

func idleCPUResourceError(err error) error {
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
		return notMeasured("descriptor limit while opening tunnels: %w", err)
	}
	return err
}

// Keep connection setup and the liveness checks outside the measured window.
func idleCPUForEach(ctx context.Context, run func(context.Context, int) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var first error
	var once sync.Once
	for worker := range idleCPUWorkers {
		wg.Go(func() {
			for i := worker; i < idleCPUTunnels && ctx.Err() == nil; i += idleCPUWorkers {
				if err := run(ctx, i); err != nil {
					once.Do(func() { first = fmt.Errorf("tunnel %d: %w", i+1, err); cancel() })
					return
				}
			}
		})
	}
	wg.Wait()
	if first != nil {
		return first
	}
	return ctx.Err()
}

func idleCPUCloseTunnels(tunnels []idleCPUTunnel) {
	for _, t := range tunnels {
		if t.conn != nil {
			_ = t.conn.Close()
		}
	}
}

func idleCPUVerifyTunnels(ctx context.Context, tunnels []idleCPUTunnel) error {
	return idleCPUForEach(ctx, func(_ context.Context, i int) error {
		t := tunnels[i]
		marker := fmt.Sprintf("idle-%03d", i+1)
		if err := t.conn.SetDeadline(time.Now().Add(idleCPULivenessWait)); err != nil {
			return err
		}
		if _, err := io.WriteString(t.conn, marker); err != nil {
			return err
		}
		got := make([]byte, len(marker))
		if _, err := io.ReadFull(t.br, got); err != nil {
			return err
		}
		if string(got) != marker {
			return fmt.Errorf("echoed %q, want %q", got, marker)
		}
		return nil
	})
}

func runIdleTunnelCPU(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var failures []error
	for _, upstream := range []bool{false, true} {
		route := "direct route"
		if upstream {
			route = "upstream route"
		}
		if err := idleCPURoute(ctx, cc, k, upstream); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", route, err))
		}
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(failures...)
}

func idleCPURoute(ctx context.Context, cc *CaseContext, k *env.KDC, upstream bool) error {
	echoAddr, stopEcho, err := startRawTarget(func(c net.Conn) {
		var r io.Reader = c
		if upstream {
			br := bufio.NewReader(c)
			req, rerr := ReadRequest(br, true)
			if rerr != nil || req.Method != "CONNECT" {
				return
			}
			if _, werr := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); werr != nil {
				return
			}
			r = br
		}
		buf := make([]byte, 64)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				if _, werr := c.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	})
	if err != nil {
		return notMeasured("start echo endpoint: %w", err)
	}
	defer stopEcho()

	p, err := startRouteProxy(ctx, cc, k, !upstream, echoAddr, "-connect-ports", "*")
	if err != nil {
		return err
	}
	defer p.Stop()

	proxyPID, err := findProxyPID(ctx, p.PID, cmp.Or(cc.executable, cc.Bin))
	if err != nil {
		return notMeasured("find proxy process: %w", err)
	}
	headroom, err := idleCPUDescriptorHeadroom(proxyPID)
	if err != nil {
		return err
	}

	target := echoAddr
	if upstream {
		target = "idle-target.example:443"
	}
	if headroom < idleCPURequiredFDHeadroom() {
		return notMeasured("too few free descriptors: %d", headroom)
	}
	tunnels := make([]idleCPUTunnel, idleCPUTunnels)
	defer idleCPUCloseTunnels(tunnels)
	err = idleCPUForEach(ctx, func(ctx context.Context, i int) error {
		t, err := idleCPUOpenTunnel(ctx, p.Addr, target)
		tunnels[i] = t
		return idleCPUResourceError(err)
	})
	if err != nil {
		return fmt.Errorf("establish %d idle tunnels: %w", idleCPUTunnels, err)
	}

	if err := sleepCtx(ctx, idleCPUSettle); err != nil {
		return err
	}
	runnableBefore, err := idleCPURunnableCount()
	if err != nil {
		return notMeasured("read scheduler load before idle window: %w", err)
	}
	cpuStart, err := env.ProcessCPUSeconds(proxyPID)
	if err != nil {
		return notMeasured("read proxy CPU before idle window: %w", err)
	}
	started := time.Now()
	if err := sleepCtx(ctx, idleCPUWindow); err != nil {
		return err
	}
	elapsed := time.Since(started)
	cpuEnd, err := env.ProcessCPUSeconds(proxyPID)
	if err != nil {
		return notMeasured("read proxy CPU after idle window: %w", err)
	}
	runnableAfter, err := idleCPURunnableCount()
	if err != nil {
		return notMeasured("read scheduler load after idle window: %w", err)
	}

	sample := idleCPUSample{
		Tunnels:        len(tunnels),
		Elapsed:        elapsed,
		CPUStart:       cpuStart,
		CPUEnd:         cpuEnd,
		CPUs:           runtime.NumCPU(),
		RunnableBefore: runnableBefore,
		RunnableAfter:  runnableAfter,
		FDHeadroom:     headroom,
	}
	return errors.Join(judgeIdleTunnelCPU(sample), idleCPUVerifyTunnels(ctx, tunnels))
}
