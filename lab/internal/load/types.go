package load

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bulk"
)

type Mode string

const (
	ModeS1      Mode = "S1"
	ModeS2      Mode = "S2"
	ModeS3      Mode = "S3"
	ModeS4      Mode = "S4"
	ModeS5      Mode = "S5"
	ModeS5burst Mode = "S5burst"
	ModeS6      Mode = "S6"
	ModeS7      Mode = "S7"
	ModeFlow    Mode = "flow"
	ModeS1bulk  Mode = "S1bulk"
)

type Config struct {
	Mode           Mode
	Target         string
	Host           string
	ConnectHost    string
	Rate           float64
	Duration       time.Duration
	Conns          int
	Workers        int
	BodySize       int
	Headers        []string
	Timeout        time.Duration
	Drain          time.Duration
	Lead           time.Duration
	QueueCap       int
	DirectToken    bool
	WarmupRequests int
	Seed           uint64
	MaxLateness    time.Duration
	SetGC          bool
	GCPercent      int
	Progress       func(Event)

	Changing *int

	Tunnels       int
	Bytes         int64
	Chunk         int
	IdleTunnels   int
	Hold          time.Duration
	ProbeSize     int
	Upload        bool
	Both          bool
	Sources       int    // S2: loopback addresses that the tunnels come from in turn, 0 for the usual one
	Beside        string // S1bulk: the upstream, asked without the proxy at the same time
	SlowReaders   int
	SlowRate      int
	SlowBody      int
	StepDuration  time.Duration
	FinalDuration time.Duration

	apart        int // workers from this one on are counted by themselves, 0 for none
	preSchedule  func()
	postSchedule func()
	stalls       *stallTracker
	windows      *windows

	dial     func(context.Context, string, time.Duration) (net.Conn, error)
	waitSlot func(time.Time)
}

type Event struct {
	Type     string `json:"type"`
	Phase    string `json:"phase"`
	UnixNano int64  `json:"unix_nano"`
	Tunnels  int    `json:"tunnels"`
	Opened   int    `json:"opened"`
	Probed   int    `json:"probed"`
}

type Errors struct {
	Connect   int64 `json:"connect"`
	Status    int64 `json:"status"`
	Timeout   int64 `json:"timeout"`
	Reset     int64 `json:"reset"`
	ShortBody int64 `json:"short_body"`
	BadHash   int64 `json:"bad_hash"`
}

func (e *Errors) add(kind string) {
	switch kind {
	case "connect":
		e.Connect++
	case "status":
		e.Status++
	case "timeout":
		e.Timeout++
	case "reset":
		e.Reset++
	case "short_body":
		e.ShortBody++
	case "bad_hash":
		e.BadHash++
	default:
		e.Reset++
	}
}

func (e *Errors) merge(o Errors) {
	e.Connect += o.Connect
	e.Status += o.Status
	e.Timeout += o.Timeout
	e.Reset += o.Reset
	e.ShortBody += o.ShortBody
	e.BadHash += o.BadHash
}

func (e Errors) Total() int64 {
	return e.Connect + e.Status + e.Timeout + e.Reset + e.ShortBody + e.BadHash
}

type WorkerCPU struct {
	Worker  int   `json:"worker"`
	Success int64 `json:"success"`
}

type ThreadCPU struct {
	ThreadID   int     `json:"thread_id"`
	CPUSeconds float64 `json:"cpu_seconds"`
}

type StepResult struct {
	Name            string         `json:"name"`
	Multiplier      float64        `json:"multiplier"`
	Rate            float64        `json:"rate"`
	DurationSeconds float64        `json:"duration_seconds"`
	Scheduled       int64          `json:"scheduled"`
	Started         int64          `json:"started"`
	Sent            int64          `json:"sent"`
	Success         int64          `json:"success"`
	Missed          int64          `json:"missed"`
	NotOffered      int64          `json:"not_offered"`
	Refused         int64          `json:"refused"`
	Failed          int64          `json:"failed"`
	GoodputRPS      float64        `json:"goodput_rps"`
	Errors          Errors         `json:"errors"`
	Latency         LatencySummary `json:"latency"`
	AtEnd           S7Where        `json:"at_end"`
}

type Result struct {
	Type                string         `json:"type"`
	Mode                string         `json:"mode"`
	Target              string         `json:"target"`
	Rate                float64        `json:"rate"`
	DurationSeconds     float64        `json:"duration_seconds"`
	WallSeconds         float64        `json:"wall_seconds"`
	Scheduled           int64          `json:"scheduled"`
	Started             int64          `json:"started"`
	Sent                int64          `json:"sent"`
	ProbeSent           int64          `json:"probe_sent"`
	ProbeSuccess        int64          `json:"probe_success"`
	ProbeStatus         int64          `json:"probe_status"`
	Success             int64          `json:"success"`
	Errors              Errors         `json:"errors"`
	LostTunnels         []LostTunnel   `json:"lost_tunnels,omitempty"`
	WarmupErrors        int64          `json:"warmup_errors"`
	Missed              int64          `json:"missed"`
	NotOffered          int64          `json:"not_offered"`
	Refused             int64          `json:"refused"`
	Failed              int64          `json:"failed"`
	Unfinished          int64          `json:"unfinished"`
	StallsOver100ms     int64          `json:"stalls_over_100ms"`
	Latency             LatencySummary `json:"latency"`
	Buckets             Buckets        `json:"latency_buckets,omitempty"`
	Windows             []Window       `json:"latency_windows,omitempty"`
	ThroughputRPS       float64        `json:"throughput_rps"`
	BytesPerSecond      float64        `json:"bytes_per_second"`
	BytesSent           int64          `json:"bytes_sent"`
	BytesReceived       int64          `json:"bytes_received"`
	TunnelsOpened       int64          `json:"tunnels_opened"`
	TunnelsProbed       int64          `json:"tunnels_probed"`
	TunnelsProbeFailed  int64          `json:"tunnels_probe_failed"`
	LastOpenMs          float64        `json:"last_open_ms,omitempty"`
	OpenLatency         LatencySummary `json:"open_latency,omitempty"`
	ProcessCPUSeconds   float64        `json:"process_cpu_seconds"`
	SchedulerCPUSeconds float64        `json:"scheduler_cpu_seconds"`
	Workers             []WorkerCPU    `json:"workers"`
	ThreadCPUs          []ThreadCPU    `json:"thread_cpus"`
	Threads             int            `json:"threads"`
	GOMAXPROCS          int            `json:"gomaxprocs"`
	GCPercent           int            `json:"gc_percent"`
	CPUsAllowed         int            `json:"cpus_allowed"`
	CPUList             string         `json:"cpu_list"`
	StartUnixNano       int64          `json:"start_unix_nano"`
	LoadUnixNano        int64          `json:"load_unix_nano,omitempty"` // when the first request was due
	EndUnixNano         int64          `json:"end_unix_nano"`
	SlowReaders         int            `json:"slow_readers,omitempty"`
	SlowRequests        int64          `json:"slow_requests,omitempty"`
	SlowBytes           int64          `json:"slow_bytes,omitempty"`
	SlowFinished        int64          `json:"slow_finished,omitempty"`
	SlowErrors          Errors         `json:"slow_errors,omitempty"`
	Beside              LatencySummary `json:"beside,omitzero"`
	BulkTunnels         int64          `json:"bulk_tunnels,omitempty"`
	BulkErrors          Errors         `json:"bulk_errors,omitzero"`
	Steps               []StepResult   `json:"steps,omitempty"`
	Recovered           bool           `json:"recovered,omitempty"`
	RecoveryMs          float64        `json:"recovery_ms,omitempty"`
}

func (c *Config) normalize() error {
	if c.Target == "" {
		return errors.New("load: empty target")
	}
	if c.Host == "" {
		c.Host = "any"
	}
	if c.ConnectHost == "" {
		c.ConnectHost = "echo:443"
		if c.Mode == ModeS4 {
			c.ConnectHost = "bulk:443"
		}
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second
	}
	if c.Drain <= 0 {
		c.Drain = 2 * time.Second
	}
	if c.Lead <= 0 {
		c.Lead = 20 * time.Millisecond
	}
	if c.QueueCap <= 0 {
		c.QueueCap = 64
	}
	if c.Sources < 0 || c.Sources > maxSources {
		return fmt.Errorf("load: %d source addresses, want 0 to %d", c.Sources, maxSources)
	}
	if c.BodySize <= 0 {
		c.BodySize = 1024
	}
	if c.GCPercent == 0 && c.SetGC {
		c.GCPercent = -1
	}
	switch c.Mode {
	case ModeS1:
		if c.Conns <= 0 {
			c.Conns = 64
		}
		if c.Rate < 0 || c.Duration <= 0 {
			return errors.New("load: S1 needs Duration, and Rate or 0 to saturate")
		}
	case ModeFlow:
		if c.Tunnels <= 0 || c.Duration <= 0 {
			return errors.New("load: flow needs Tunnels and Duration")
		}
	case ModeS1bulk:
		if c.Conns <= 0 || c.Tunnels <= 0 || c.Rate <= 0 || c.Duration <= 0 {
			return errors.New("load: S1bulk needs Conns, Tunnels, Rate and Duration")
		}
	case ModeS2:
		if c.Workers <= 0 {
			if c.Conns > 0 {
				c.Workers = c.Conns
			} else {
				c.Workers = 32
			}
		}
		if c.Rate < 0 || c.Duration <= 0 {
			return errors.New("load: S2 needs Duration, and Rate or 0 to saturate")
		}
		if c.BodySize <= 0 {
			c.BodySize = 64
		}
	case ModeS4:
		if c.Tunnels <= 0 {
			c.Tunnels = 16
		}
		if c.Bytes <= 0 {
			c.Bytes = 64 << 20
		}
		if c.Chunk <= 0 {
			c.Chunk = 64 << 10
		}
	case ModeS5:
		if c.IdleTunnels < 0 {
			return errors.New("load: negative IdleTunnels")
		}
		if c.Hold <= 0 {
			c.Hold = time.Second
		}
		if c.ProbeSize <= 0 {
			c.ProbeSize = 16 << 10
		}
	case ModeS5burst:
		if c.IdleTunnels <= 0 {
			c.IdleTunnels = 500
		}
	case ModeS3:
		if c.Conns <= 0 {
			c.Conns = 16
		}
		if c.Duration <= 0 {
			return errors.New("load: S3 needs Duration")
		}
		if c.BodySize < bulk.TagSize {
			return errors.New("load: S3 needs bodies of 16 bytes or more")
		}
	case ModeS6:
		if c.Conns <= 0 {
			c.Conns = 64
		}
		if c.Rate <= 0 || c.Duration <= 0 {
			return errors.New("load: S6 needs Rate and Duration")
		}
		if c.SlowReaders <= 0 {
			c.SlowReaders = 64
		}
		if c.SlowRate <= 0 {
			c.SlowRate = 32 * 1024
		}
		if c.SlowBody <= 0 {
			c.SlowBody = 64 << 20
		}
	case ModeS7:
		if c.Conns <= 0 || c.Conns > 512 {
			c.Conns = 512
		}
		if c.Rate <= 0 {
			return errors.New("load: S7 needs Rate")
		}
		if c.StepDuration <= 0 {
			c.StepDuration = time.Second
		}
		if c.FinalDuration <= 0 {
			c.FinalDuration = 2 * time.Second
		}
		if c.FinalDuration < 500*time.Millisecond {
			return errors.New("load: S7 needs FinalDuration >= 500ms")
		}
	default:
		return errors.New("load: unknown mode " + string(c.Mode))
	}
	if c.Duration > 60*time.Second {
		c.Duration = 60 * time.Second
	}
	if c.Hold > 60*time.Second {
		c.Hold = 60 * time.Second
	}
	if c.StepDuration > 60*time.Second {
		c.StepDuration = 60 * time.Second
	}
	if c.FinalDuration > 60*time.Second {
		c.FinalDuration = 60 * time.Second
	}
	return nil
}

func Run(ctx context.Context, cfg Config) (*Result, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	if cfg.SetGC {
		old := debug.SetGCPercent(cfg.GCPercent)
		defer debug.SetGCPercent(old)
	}
	if len(cfg.Headers) > 0 {
		clientHeaders = defaultHeaders + strings.Join(cfg.Headers, "\r\n") + "\r\n"
	}
	cpus, cpuList := allowedCPUs()
	res := &Result{
		Type:        "result",
		Mode:        string(cfg.Mode),
		Target:      cfg.Target,
		Rate:        cfg.Rate,
		GCPercent:   cfg.GCPercent,
		Threads:     readThreadCount(),
		CPUsAllowed: cpus,
		CPUList:     cpuList,
		GOMAXPROCS:  runtime.GOMAXPROCS(0),
	}
	if cfg.SetGC {
		res.GCPercent = cfg.GCPercent
	} else {
		res.GCPercent = 100
	}
	startCPU := processCPUSeconds()
	startThreads := snapshotThreadCPU()
	startUnix := time.Now()
	res.StartUnixNano = startUnix.UnixNano()
	var err error
	switch cfg.Mode {
	case ModeS1:
		err = runS1(ctx, &cfg, res)
	case ModeS2:
		err = runS2(ctx, &cfg, res)
	case ModeFlow:
		err = runFlow(ctx, &cfg, res)
	case ModeS1bulk:
		err = runS1bulk(ctx, &cfg, res)
	case ModeS4:
		err = runS4(ctx, &cfg, res)
	case ModeS5:
		err = runS5(ctx, &cfg, res)
	case ModeS5burst:
		err = runS5burst(ctx, &cfg, res)
	case ModeS3:
		err = runS3(ctx, &cfg, res)
	case ModeS6:
		err = runS6(ctx, &cfg, res)
	case ModeS7:
		err = runS7(ctx, &cfg, res)
	}
	res.EndUnixNano = time.Now().UnixNano()
	res.WallSeconds = time.Since(startUnix).Seconds()
	res.ProcessCPUSeconds = processCPUSeconds() - startCPU
	res.ThreadCPUs = diffThreadCPU(startThreads, snapshotThreadCPU())
	res.Threads = readThreadCount()
	if err != nil {
		return res, err
	}
	return res, nil
}

func snapshotThreadCPU() map[int]float64 {
	out := make(map[int]float64)
	entries, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return out
	}
	for _, e := range entries {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile("/proc/self/task/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// After the final ')', utime and stime are fields 14 and 15 (indexes 11 and 12
		// of the rest).
		end := bytesLastIndexByte(data, ')')
		if end < 0 || end+2 >= len(data) {
			continue
		}
		fields := strings.Fields(string(data[end+2:]))
		if len(fields) < 13 {
			continue
		}
		utime, err1 := strconv.ParseInt(fields[11], 10, 64)
		stime, err2 := strconv.ParseInt(fields[12], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		// CLK_TCK is 100 on Linux x86-64 / WSL.
		out[tid] = float64(utime+stime) / 100.0
	}
	return out
}

func bytesLastIndexByte(b []byte, c byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == c {
			return i
		}
	}
	return -1
}

func diffThreadCPU(before, after map[int]float64) []ThreadCPU {
	var out []ThreadCPU
	for tid, end := range after {
		delta := end - before[tid]
		if delta > 0 {
			out = append(out, ThreadCPU{ThreadID: tid, CPUSeconds: delta})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ThreadID < out[j].ThreadID })
	return out
}

func readThreadCount() int {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Threads:") {
			n, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Threads:")))
			return n
		}
	}
	return 0
}

func allowedCPUs() (total int, list string) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return runtime.NumCPU(), ""
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "Cpus_allowed_list:") {
			continue
		}
		list = strings.TrimSpace(strings.TrimPrefix(line, "Cpus_allowed_list:"))
		for _, part := range strings.Split(list, ",") {
			if part == "" {
				continue
			}
			if i := strings.IndexByte(part, '-'); i >= 0 {
				lo, _ := strconv.Atoi(part[:i])
				hi, _ := strconv.Atoi(part[i+1:])
				if hi >= lo {
					total += hi - lo + 1
				}
			} else if _, err := strconv.Atoi(part); err == nil {
				total++
			}
		}
		if total > 0 {
			return total, list
		}
	}
	return runtime.NumCPU(), ""
}

// Thread CPU via getrusage(RUSAGE_THREAD) is exact for a goroutine pinned
// with runtime.LockOSThread.
func threadCPUSeconds() (seconds float64, tid int) {
	tid = syscall.Gettid()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_THREAD, &ru); err != nil {
		return 0, tid
	}
	return timevalSeconds(ru.Utime) + timevalSeconds(ru.Stime), tid
}

func processCPUSeconds() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return timevalSeconds(ru.Utime) + timevalSeconds(ru.Stime)
}

func timevalSeconds(tv syscall.Timeval) float64 {
	return float64(tv.Sec) + float64(tv.Usec)/1e6
}

var tokenCounter atomic.Uint64

const ownToken = "loadgen-"

// OwnToken tells the token of a request without a proxy from one that a proxy got from Kerberos.
func OwnToken(token string) bool {
	raw, err := base64.StdEncoding.DecodeString(token)
	return err == nil && strings.HasPrefix(string(raw), ownToken)
}

func fakeToken() string {
	buf := make([]byte, 12)
	_, _ = rand.Read(buf)
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], tokenCounter.Add(1))
	buf = append(buf, ctr[:]...)
	raw := append([]byte(ownToken), buf...)
	return base64.StdEncoding.EncodeToString(raw)
}

func dialTCP(ctx context.Context, target string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, nil
}

// ipBindAddressNoPort is IP_BIND_ADDRESS_NO_PORT: connect chooses the port, so that each source address has all of them for itself.
const ipBindAddressNoPort = 24

// maxSources keeps the addresses of sourceOf within 127.0.0.0/24.
const maxSources = 250

// sourceOf gives each worker one of n loopback addresses.
func sourceOf(worker, n int) *net.TCPAddr {
	if n == 0 {
		return nil
	}
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(1+worker%n))}
}

// Linux can reset a connection when the handshake's first data and an ACK
// arrive together on two CPUs. torvalds/linux commit 1532ed0d0753, in 6.19,
// 6.12.63 and 6.6.120, repairs most of it.
func dialWithoutACK(ctx context.Context, target string, source *net.TCPAddr, timeout time.Duration) (net.Conn, error) {
	var failed error
	d := net.Dialer{Timeout: timeout, Control: func(_, _ string, c syscall.RawConn) error {
		err := c.Control(func(fd uintptr) {
			failed = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_QUICKACK, 0)
			if source != nil {
				failed = errors.Join(failed, syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBindAddressNoPort, 1))
			}
		})
		return errors.Join(err, failed)
	}}
	if source != nil {
		d.LocalAddr = source
	}
	conn, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	_ = conn.(*net.TCPConn).SetNoDelay(true)
	return conn, nil
}

func errorKind(err error, phase string) string {
	if err == nil {
		return ""
	}
	if phase == "connect" {
		return "connect"
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		if phase == "body" {
			return "short_body"
		}
		return "reset"
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNABORTED) {
		return "reset"
	}
	if phase == "body" {
		return "short_body"
	}
	return "reset"
}
