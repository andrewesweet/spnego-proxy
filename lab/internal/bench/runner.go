package bench

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

func findRoot() (string, error) {
	if v := os.Getenv("LAB_ROOT"); v != "" {
		return filepath.Abs(v)
	}
	starts := []string{}
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	if _, file, _, ok := runtime.Caller(0); ok {
		starts = append(starts, filepath.Dir(file))
	}
	for _, start := range starts {
		dir, err := filepath.Abs(start)
		if err != nil {
			continue
		}
		for i := 0; i < 12; i++ {
			if st, err := os.Stat(filepath.Join(dir, "lab", "contestants")); err == nil && st.IsDir() {
				return dir, nil
			}
			if _, err := os.Stat(filepath.Join(dir, "contestants")); err == nil {
				if filepath.Base(dir) == "lab" {
					return filepath.Dir(dir), nil
				}
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "", errors.New("bench: cannot locate repository root containing lab/contestants")
}

func BuildHelpers(ctx context.Context, root, dir string) (loadgen, upstreamd string, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	loadgen = filepath.Join(dir, "loadgen")
	upstreamd = filepath.Join(dir, "upstreamd")
	labDir := filepath.Join(root, "lab")
	build := func(out, pkg string) error {
		// -trimpath and -buildvcs=false make equal sources give equal binaries in every checkout.
		cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-o", out, pkg)
		cmd.Dir = labDir
		outBytes, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("build %s: %w: %s", pkg, err, strings.TrimSpace(string(outBytes)))
		}
		return nil
	}
	if err := build(loadgen, "./internal/load/cmd/loadgen"); err != nil {
		return "", "", err
	}
	if err := build(upstreamd, "./internal/bench/cmd/upstreamd"); err != nil {
		return "", "", err
	}
	return loadgen, upstreamd, nil
}

func commandVersion(ctx context.Context, root, name string, args ...string) string {
	return versionWith(ctx, nil, root, name, args...)
}

func versionWith(ctx context.Context, environ []string, root, name string, args ...string) string {
	if name == "oha" {
		if _, err := exec.LookPath("oha"); err != nil {
			if home, err := os.UserHomeDir(); err == nil {
				cand := filepath.Join(home, ".local", "bin", "oha")
				if st, err := os.Stat(cand); err == nil && !st.IsDir() {
					name = cand
				}
			}
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.Dir, cmd.Env = root, environ
	out, err := cmd.Output()
	if err != nil {
		return "absent"
	}
	line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	if line == "" {
		return "absent"
	}
	return line
}

// A contestant's own directory chooses its compiler, which need not be the machine default.
func compilerVersion(ctx context.Context, root, contestant, name string, args ...string) string {
	c, err := env.LoadContestant(contestant)
	if err != nil {
		return "absent"
	}
	return versionWith(ctx, c.Environ(), filepath.Join(root, c.Dir), name, args...)
}

func labRevision() string {
	var settings []debug.BuildSetting
	if info, ok := debug.ReadBuildInfo(); ok {
		settings = info.Settings
	}
	sum := "unreadable"
	if path, err := os.Executable(); err == nil {
		sum = fileHash(path)
	}
	return revisionFrom(settings, sum)
}

func revisionFrom(settings []debug.BuildSetting, sum string) string {
	revision, dirty := "", false
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	short := "sha256:" + sum[:min(16, len(sum))]
	switch {
	case revision == "":
		return short
	case dirty:
		return revision + "+dirty." + short
	}
	return revision
}

func collectVersions(ctx context.Context, root string, contestants ...Contestant) (string, map[string]string) {
	versions := map[string]string{
		"go":     compilerVersion(ctx, root, "go", "go", "version"),
		"rustc":  compilerVersion(ctx, root, "rust", "rustc", "--version"),
		"blood":  compilerVersion(ctx, root, "blood", "blood", "--version"),
		"oha":    commandVersion(ctx, root, "oha", "--version"),
		"kernel": commandVersion(ctx, root, "uname", "-sr"),
		"git":    commandVersion(ctx, root, "git", "--version"),
		"net":    cmp.Or(os.Getenv("LAB_NET"), "host"),
	}
	if pin, ok, err := env.PinnedToolchain(filepath.Join(root, "lab", "toolchains.json"), "goose", ""); err == nil && ok {
		versions["goose"] = compilerVersion(ctx, root, "goose", "sh", "-c", pin.Run)
	}
	for _, c := range contestants {
		if port, _, chosen := strings.Cut(c.Settings, "@"); chosen && port == "blood" {
			versions[c.Settings] = compilerVersion(ctx, root, c.Settings, "blood", "--version")
		}
	}
	return labRevision(), versions
}

func limitsFor(budget int, mask string) (string, env.Limits) {
	cpus := "0"
	if budget == 2 {
		cpus = "0,2"
	}
	if mask == "B" {
		if budget == 2 {
			cpus = "1,3"
		} else {
			cpus = "2"
		}
	}
	return cpus, env.Limits{CPUs: cpus, MemoryMax: "4G", TasksMax: 4096, Workers: budget}
}

type upstreamStats struct {
	Addr        string            `json:"addr"`
	Stats       upstreamStatsData `json:"stats"`
	CPUSeconds  float64           `json:"cpu_seconds"`
	Threads     int               `json:"threads"`
	CPUsAllowed int               `json:"cpus_allowed"`
	CPUList     string            `json:"cpu_list"`
}

type upstreamStatsData struct {
	Conns          int64            `json:"Conns"`
	Requests       int64            `json:"Requests"`
	Connects       int64            `json:"Connects"`
	BytesIn        int64            `json:"BytesIn"`
	BytesOut       int64            `json:"BytesOut"`
	BlockedWrites  int64            `json:"BlockedWrites"`
	BlockedBodies  int64            `json:"BlockedBodies"`
	DistinctTokens int64            `json:"DistinctTokens"`
	ChangingFields int64            `json:"ChangingFields"`
	Violations     map[string]int64 `json:"Violations"`
	TokenSample    []string         `json:"TokenSample"`
}

type upSnapshot struct {
	Requests      int64
	Conns         int64
	Connects      int64
	BytesIn       int64
	BytesOut      int64
	BlockedWrites int64
	BlockedBodies int64
	Violations    int64
	Fields        int64
	CPUSeconds    float64
	Threads       int
	CPUsAllowed   int
	CPUList       string
	Tokens        []string
}

type upstreamProc struct {
	addr   string
	admin  string
	cmd    *exec.Cmd
	cancel context.CancelFunc
	stderr *bytes.Buffer
	client *http.Client
	done   chan struct{}
}

func startUpstreamd(ctx context.Context, bin, cpus string, environ ...string) (*upstreamProc, error) {
	pctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(pctx, "taskset", "-c", cpus, bin, "-addr", "127.0.0.1:0", "-admin", "127.0.0.1:0")
	cmd.Env = append(os.Environ(), environ...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	u := &upstreamProc{cmd: cmd, cancel: cancel, stderr: &stderr, client: &http.Client{Timeout: 5 * time.Second}, done: make(chan struct{})}
	lineCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		br := bufio.NewReader(stdout)
		line, err := br.ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		lineCh <- line
		_, _ = io.Copy(io.Discard, br)
	}()
	select {
	case line := <-lineCh:
		var startup struct {
			Addr  string `json:"addr"`
			Admin string `json:"admin"`
		}
		if err := json.Unmarshal([]byte(line), &startup); err != nil {
			_ = u.stop()
			return nil, fmt.Errorf("upstreamd startup: %w: %q", err, line)
		}
		u.addr, u.admin = startup.Addr, startup.Admin
	case err := <-errCh:
		_ = u.stop()
		return nil, fmt.Errorf("upstreamd startup: %w: %s", err, strings.TrimSpace(stderr.String()))
	case <-time.After(10 * time.Second):
		_ = u.stop()
		return nil, fmt.Errorf("upstreamd startup timeout: %s", strings.TrimSpace(stderr.String()))
	case <-ctx.Done():
		_ = u.stop()
		return nil, ctx.Err()
	}
	go func() {
		_ = cmd.Wait()
		close(u.done)
	}()
	return u, nil
}

func (u *upstreamProc) stop() error {
	if u == nil {
		return nil
	}
	if u.cmd != nil && u.cmd.Process != nil {
		_ = u.cmd.Process.Signal(os.Interrupt)
	}
	if u.cancel != nil {
		u.cancel()
	}
	select {
	case <-u.done:
	case <-time.After(2 * time.Second):
		if u.cmd != nil && u.cmd.Process != nil {
			_ = u.cmd.Process.Kill()
		}
	}
	return nil
}

func (u *upstreamProc) snapshot(ctx context.Context) (upSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.admin+"/stats", nil)
	if err != nil {
		return upSnapshot{}, err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return upSnapshot{}, err
	}
	defer resp.Body.Close()
	var body upstreamStats
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return upSnapshot{}, err
	}
	var viol int64
	for _, n := range body.Stats.Violations {
		viol += n
	}
	return upSnapshot{
		Requests:      body.Stats.Requests,
		Conns:         body.Stats.Conns,
		Connects:      body.Stats.Connects,
		BytesIn:       body.Stats.BytesIn,
		BytesOut:      body.Stats.BytesOut,
		BlockedWrites: body.Stats.BlockedWrites,
		BlockedBodies: body.Stats.BlockedBodies,
		Violations:    viol,
		Fields:        body.Stats.ChangingFields,
		CPUSeconds:    body.CPUSeconds,
		Threads:       body.Threads,
		CPUsAllowed:   body.CPUsAllowed,
		CPUList:       body.CPUList,
		Tokens:        body.Stats.TokenSample,
	}, nil
}

type runner struct {
	kdc          *env.KDC
	genPID       int
	sources      int
	bindMs       float64
	cpus         helperCPUs
	up           *upstreamProc
	upstreams    map[string]*upstreamProc
	scenario     string
	genCPUList   string
	upCPUList    string
	loadgenBin   string
	upstreamdBin string
	wrkScript    string
	root         string
	revision     string
	versions     map[string]string
	opts         Options
	win          *winSampler
	winNote      string
}

func (r *runner) end(proxy *env.Proxy) {
	if r.opts.Terminate {
		if err := proxy.Signal(syscall.SIGTERM); err == nil {
			if code, err := proxy.Wait(terminateWait); code == -1 {
				r.progressf("ended by force after SIGTERM: %v", err)
			}
		}
	}
	_ = proxy.Stop()
}

// Longer than the proxy's 30 s default drain timeout.
const terminateWait = 40 * time.Second

func (r *runner) progressf(format string, args ...any) {
	r.opts.Progress(fmt.Sprintf(format, args...))
}

func loadgenArgs(cfg load.Config, cpus int) []string {
	procs := strconv.Itoa(max(4, cpus))
	if cfg.Mode == load.ModeS4 || cfg.Mode == load.ModeFlow {
		procs = "0"
	}
	if cfg.Mode == load.ModeS1bulk {
		procs = strconv.Itoa(besideProcs)
	}
	args := []string{
		"-mode", string(cfg.Mode),
		"-target", cfg.Target,
		"-host", cfg.Host,
		"-connect-host", cfg.ConnectHost,
		"-rate", strconv.FormatFloat(cfg.Rate, 'f', -1, 64),
		"-duration", cfg.Duration.String(),
		"-conns", strconv.Itoa(cfg.Conns),
		"-workers", strconv.Itoa(cfg.Workers),
		"-body", strconv.Itoa(cfg.BodySize),
		"-timeout", cfg.Timeout.String(),
		"-drain", cfg.Drain.String(),
		"-lead", cfg.Lead.String(),
		"-queue", strconv.Itoa(cfg.QueueCap),
		"-warmup", strconv.Itoa(cfg.WarmupRequests),
		"-seed", strconv.FormatUint(cfg.Seed, 10),
		"-gc", strconv.Itoa(cfg.GCPercent),
		"-gomaxprocs", procs,
		"-tunnels", strconv.Itoa(cfg.Tunnels),
		"-bytes", strconv.FormatInt(cfg.Bytes, 10),
		"-chunk", strconv.Itoa(cfg.Chunk),
		"-idle", strconv.Itoa(cfg.IdleTunnels),
		"-hold", cfg.Hold.String(),
		"-probe", strconv.Itoa(cfg.ProbeSize),
		"-slow-readers", strconv.Itoa(cfg.SlowReaders),
		"-slow-rate", strconv.Itoa(cfg.SlowRate),
		"-slow-body", strconv.Itoa(cfg.SlowBody),
		"-step", cfg.StepDuration.String(),
		"-final", cfg.FinalDuration.String(),
	}
	for _, h := range cfg.Headers {
		args = append(args, "-header", h)
	}
	if cfg.Changing != nil {
		args = append(args, "-changing", strconv.Itoa(*cfg.Changing))
	}
	if cfg.DirectToken {
		args = append(args, "-direct-token")
	}
	if cfg.Beside != "" {
		args = append(args, "-beside", cfg.Beside)
	}
	if cfg.Sources > 0 {
		args = append(args, "-sources", strconv.Itoa(cfg.Sources))
	}
	if cfg.Both {
		args = append(args, "-both")
	}
	if cfg.Upload {
		args = append(args, "-upload")
	}
	return args
}

func (r *runner) runLoadgen(ctx context.Context, cfg load.Config, onEvent func(load.Event)) (*load.Result, error) {
	maxDur := 65 * time.Second
	if cfg.Duration > 0 && cfg.Duration < 60*time.Second {
		maxDur = cfg.Duration + 20*time.Second
	}
	if cfg.Hold > 0 && cfg.Hold < 60*time.Second {
		if cfg.Hold+20*time.Second > maxDur {
			maxDur = cfg.Hold + 20*time.Second
		}
	}
	if cfg.Bytes > 0 {
		maxDur = 3 * time.Minute
	}
	lctx, cancel := context.WithTimeout(ctx, maxDur)
	defer cancel()
	cpus, _ := r.cpus.split(r.scenario)
	list, err := parseCPUs(cpus)
	if err != nil {
		return nil, err
	}
	args := append([]string{"-c", cpus, r.loadgenBin}, loadgenArgs(cfg, len(list))...)
	cmd := exec.CommandContext(lctx, "taskset", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start loadgen: %w", err)
	}
	defer stdin.Close()
	r.genPID = cmd.Process.Pid
	defer func() { r.genPID = 0 }()
	var result *load.Result
	dec := json.NewDecoder(bufio.NewReaderSize(stdout, 64*1024))
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return nil, fmt.Errorf("decode loadgen output: %w: stderr=%s", err, strings.TrimSpace(stderr.String()))
		}
		var head struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			continue
		}
		switch head.Type {
		case "event":
			var ev load.Event
			if err := json.Unmarshal(raw, &ev); err == nil && onEvent != nil {
				onEvent(ev)
			}
			if err == nil && ev.Phase == "measure_end" {
				_, _ = io.WriteString(stdin, "ok\n")
			}
		case "result":
			var res load.Result
			if err := json.Unmarshal(raw, &res); err != nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				return nil, fmt.Errorf("decode loadgen result: %w", err)
			}
			result = &res
			r.genCPUList = res.CPUList
		}
	}
	if err := cmd.Wait(); err != nil {
		return result, fmt.Errorf("loadgen exited: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if result == nil {
		return nil, fmt.Errorf("loadgen produced no result: %s", strings.TrimSpace(stderr.String()))
	}
	return result, nil
}

type counterSnapshot struct {
	proxy    env.Usage
	upstream upSnapshot
	genCPU   float64
	guest    otherCPUSample
	took     time.Duration
	at       time.Time
}

func (r *runner) snapshotCounters(ctx context.Context, proxy *env.Proxy) (counterSnapshot, error) {
	start := time.Now()
	var s counterSnapshot
	s.at = start
	var err error
	s.proxy, err = proxy.Usage()
	if err != nil {
		s.took = time.Since(start)
		return s, err
	}
	s.upstream, err = r.up.snapshot(ctx)
	if err != nil {
		s.took = time.Since(start)
		return s, err
	}
	r.upCPUList = s.upstream.CPUList
	if r.genPID > 0 {
		s.genCPU, err = env.ProcessCPUSeconds(r.genPID)
		if err != nil {
			s.took = time.Since(start)
			return s, err
		}
	}
	s.guest = sampleOtherCPU()
	s.took = time.Since(start)
	return s, nil
}

type measurement struct {
	gen           *load.Result
	proxy         *env.Proxy
	before        env.Usage
	after         env.Usage
	upBefore      upSnapshot
	upAfter       upSnapshot
	wall          float64
	elapsed       time.Duration
	labCPU        float64
	genCPU        float64
	systemCPU     float64
	unassignedCPU float64
	counterRead   time.Duration
	genPeak       float64
	upPeak        float64
	steps         []stepCPU
	gaps          []clockGap
	clocked       bool
}

type measureOpts struct {
	cfg       load.Config
	extraArgs []string
	warmup    int
	peaks     bool
	clock     bool
	steps     []time.Duration
	onEvent   func(load.Event, *env.Proxy)
}

func (r *runner) measure(ctx context.Context, c Contestant, budget int, mask string, mo measureOpts) (*measurement, error) {
	_, lim := limitsFor(budget, mask)
	pctx := ctx
	if len(c.Env) > 0 {
		pctx = env.WithEnv(ctx, c.Env)
	}
	proxy := env.NoProxy(r.up.addr)
	if !c.direct() {
		var err error
		if proxy, err = env.StartProxy(pctx, c.Bin, r.kdc, r.up.addr, lim, mo.extraArgs...); err != nil {
			return nil, err
		}
		defer r.end(proxy)
	}
	if mo.warmup > 0 && !c.direct() {
		if err := warmupProxy(ctx, proxy.Addr, mo.warmup); err != nil {
			return nil, fmt.Errorf("warm-up: %w", err)
		}
	}
	startSnap, snapErr := r.snapshotCounters(ctx, proxy)
	if snapErr != nil {
		return nil, snapErr
	}
	cfg := mo.cfg
	cfg.Target, cfg.DirectToken = proxy.Addr, c.direct()
	start := time.Now()
	var midSnap, endSnap counterSnapshot
	var snapAtErr error
	haveMid, haveEnd := false, false
	var genPeak, upPeak float64
	var stopGen, stopUp func() float64
	var stopSteps func() []stepCPU
	var stopClocks func() ([]clockGap, bool)
	var gaps []clockGap
	clocked := false
	var steps []stepCPU
	stopPeaks := func() {
		if stopGen != nil {
			genPeak, upPeak = stopGen(), stopUp()
			stopGen, stopUp = nil, nil
		}
		if stopSteps != nil {
			steps, stopSteps = stopSteps(), nil
		}
		if stopClocks != nil {
			gaps, clocked = stopClocks()
			stopClocks = nil
		}
	}
	gen, err := r.runLoadgen(ctx, cfg, func(ev load.Event) {
		switch ev.Phase {
		case "measure_start":
			if !haveMid {
				if s, serr := r.snapshotCounters(ctx, proxy); serr == nil {
					midSnap = s
					haveMid = true
				} else if snapAtErr == nil {
					snapAtErr = serr
				}
				if mo.peaks {
					stopGen = watchPeak(processCPU(r.genPID), peakInterval)
					stopUp = watchPeak(processCPU(r.up.cmd.Process.Pid), peakInterval)
				}
				if mo.clock {
					stopClocks = watchClocks(r.clockCPUs(budget, mask))
				}
				if mo.steps != nil {
					stopSteps = watchSteps(stepBounds(time.Unix(0, ev.UnixNano).Add(cfg.Lead), mo.steps), r.cpuReader(proxy))
				}
			}
		case "measure_end":
			stopPeaks()
			if !haveEnd {
				if s, serr := r.snapshotCounters(ctx, proxy); serr == nil {
					endSnap = s
					haveEnd = true
				} else if snapAtErr == nil {
					snapAtErr = serr
				}
			}
		}
		if mo.onEvent != nil {
			mo.onEvent(ev, proxy)
		}
	})
	elapsed := time.Since(start)
	stopPeaks()
	if err != nil && gen == nil {
		return nil, err
	}
	if snapAtErr != nil {
		return nil, snapAtErr
	}
	if !haveMid {
		midSnap = startSnap
	}
	if !haveEnd {
		s, serr := r.snapshotCounters(ctx, proxy)
		if serr != nil {
			return nil, serr
		}
		if gen != nil {
			s.genCPU = midSnap.genCPU + gen.ProcessCPUSeconds
		}
		endSnap = s
	}
	proxyCPU := max(0, (endSnap.proxy.CPU - midSnap.proxy.CPU).Seconds())
	upCPU := max(0, endSnap.upstream.CPUSeconds-midSnap.upstream.CPUSeconds)
	genCPU := max(0, endSnap.genCPU-midSnap.genCPU)
	systemCPU := systemCPUSeconds(midSnap.guest, endSnap.guest)
	labCPU := labCPUSeconds(midSnap.guest, endSnap.guest)
	unassigned := max(0, systemCPU-proxyCPU-genCPU-upCPU)
	wall := elapsed.Seconds()
	if gen != nil && gen.WallSeconds > 0 {
		wall = gen.WallSeconds
	}
	if haveMid && haveEnd {
		if d := endSnap.at.Sub(midSnap.at).Seconds(); d > 0 {
			wall = d
		}
	}
	if gen != nil {
		for i := range gaps {
			gaps[i].StartMs = ms(gaps[i].due.Sub(time.Unix(0, gen.LoadUnixNano)))
		}
	}
	counterRead := max(midSnap.took, endSnap.took)
	return &measurement{
		gen: gen, proxy: proxy,
		before: midSnap.proxy, after: endSnap.proxy,
		upBefore: midSnap.upstream, upAfter: endSnap.upstream,
		wall: wall, elapsed: elapsed, labCPU: labCPU,
		genCPU: genCPU, systemCPU: systemCPU, unassignedCPU: unassigned,
		counterRead: counterRead,
		genPeak:     genPeak, upPeak: upPeak, steps: steps, gaps: gaps, clocked: clocked,
	}, err
}

func warmupProxy(ctx context.Context, addr string, n int) error {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(conn)
	for i := 0; i < n; i++ {
		req := fmt.Sprintf("GET http://any/bytes/256?seed=warm%d HTTP/1.1\r\nHost: any\r\n\r\n", i)
		if _, err := io.WriteString(conn, req); err != nil {
			return err
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("warm-up status %d", resp.StatusCode)
		}
	}
	return nil
}

func singleGET(ctx context.Context, addr, target string) (int, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.WriteString(conn, "GET "+target+" HTTP/1.1\r\nHost: any\r\n\r\n"); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

func keepAliveGETs(ctx context.Context, addr string, n int) ([]net.Conn, error) {
	conns := make([]net.Conn, 0, n)
	cleanup := func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	for i := 0; i < n; i++ {
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			cleanup()
			return nil, err
		}
		conns = append(conns, conn)
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		bw := bufio.NewWriter(conn)
		fmt.Fprintf(bw, "GET http://any/bytes/256?seed=loaded%d HTTP/1.1\r\nHost: any\r\n\r\n", i)
		if err := bw.Flush(); err != nil {
			cleanup()
			return nil, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
		if err != nil {
			cleanup()
			return nil, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			cleanup()
			return nil, fmt.Errorf("loaded GET status %d", resp.StatusCode)
		}
	}
	return conns, nil
}

func copyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func errsJSON(e load.Errors) ErrorsJSON {
	return errorsFromCounts(e.Connect, e.Status, e.Timeout, e.Reset, e.ShortBody, e.BadHash)
}
