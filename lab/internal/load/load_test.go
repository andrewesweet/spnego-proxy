package load

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bulk"
	"github.com/andrewesweet/spnego-proxy/lab/internal/upstream"
)

type s1Opts struct {
	delay        time.Duration
	mode         string
	requireToken bool
	stall        func()
}

type s1Server struct {
	ln         net.Listener
	opts       s1Opts
	mu         sync.Mutex
	tokens     map[string]bool
	violations atomic.Int64
	requests   atomic.Int64
}

func startS1Server(t *testing.T, opts s1Opts) *s1Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &s1Server{ln: ln, opts: opts, tokens: make(map[string]bool)}
	go s.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *s1Server) addr() string { return s.ln.Addr().String() }

func (s *s1Server) tokenCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tokens)
}

func (s *s1Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *s1Server) handle(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReaderSize(conn, 16*1024)
	bw := bufio.NewWriterSize(conn, 16*1024)
	tokenSeen := false
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		auth := ""
		for {
			h, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if h == "\r\n" || h == "\n" {
				break
			}
			lower := strings.ToLower(h)
			if strings.HasPrefix(lower, "proxy-authorization:") {
				if i := strings.IndexByte(h, ':'); i >= 0 {
					auth = strings.TrimSpace(h[i+1:])
				}
			}
		}
		if s.opts.requireToken {
			if !tokenSeen {
				if auth == "" {
					s.violations.Add(1)
					_, _ = bw.WriteString("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
					_ = bw.Flush()
					return
				}
				s.mu.Lock()
				dup := s.tokens[auth]
				if !dup {
					s.tokens[auth] = true
				}
				s.mu.Unlock()
				if dup {
					s.violations.Add(1)
					_, _ = bw.WriteString("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
					_ = bw.Flush()
					return
				}
				tokenSeen = true
			} else if auth != "" {
				s.violations.Add(1)
				_, _ = bw.WriteString("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
				_ = bw.Flush()
				return
			}
		}
		size := 1024
		var seed uint64 = 1
		if i := strings.Index(line, "/bytes/"); i >= 0 {
			rest := line[i+len("/bytes/"):]
			if q := strings.IndexByte(rest, '?'); q >= 0 {
				size, _ = strconv.Atoi(rest[:q])
				rest = rest[q+1:]
			}
			if sp := strings.IndexByte(rest, ' '); sp >= 0 {
				rest = rest[:sp]
			}
			if strings.HasPrefix(rest, "seed=") {
				seed, _ = strconv.ParseUint(rest[len("seed="):], 10, 64)
			}
		}
		if size <= 0 {
			size = 1
		}
		switch s.opts.mode {
		case "reset":
			return
		case "timeout":
			time.Sleep(300 * time.Millisecond)
			return
		}
		time.Sleep(s.opts.delay)
		if s.opts.stall != nil {
			s.opts.stall()
		}
		if s.opts.mode == "status500" {
			_, _ = bw.WriteString("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
			s.requests.Add(1)
			if err := bw.Flush(); err != nil {
				return
			}
			continue
		}
		body := make([]byte, size)
		bulk.Fill(body, seed)
		sum := sha256.Sum256(body)
		hashHex := hex.EncodeToString(sum[:])
		if s.opts.mode == "badhash" {
			hashHex = strings.Repeat("0", 64)
		}
		writeLen := len(body)
		if s.opts.mode == "shortbody" {
			writeLen = len(body) / 2
		}
		fmt.Fprintf(bw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nX-Body-SHA256: %s\r\n\r\n", size, hashHex)
		_, _ = bw.Write(body[:writeLen])
		s.requests.Add(1)
		if err := bw.Flush(); err != nil {
			return
		}
		if s.opts.mode == "shortbody" {
			return
		}
	}
}

type echoOpts struct {
	from           func(net.Addr)
	refuse         string
	statusBad      bool
	corrupt        bool
	closeAfterOpen time.Duration
	echoDelay      time.Duration
}

type echoServer struct {
	ln   net.Listener
	opts echoOpts
}

func startEchoServer(t *testing.T, opts echoOpts) *echoServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &echoServer{ln: ln, opts: opts}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *echoServer) addr() string { return s.ln.Addr().String() }

func (s *echoServer) handle(conn net.Conn) {
	if s.opts.from != nil {
		s.opts.from(conn.RemoteAddr())
	}
	defer conn.Close()
	br := bufio.NewReaderSize(conn, 64*1024)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	if !strings.HasPrefix(line, "CONNECT ") {
		return
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if h == "\r\n" || h == "\n" {
			break
		}
	}
	if s.opts.refuse != "" {
		_, _ = io.WriteString(conn, s.opts.refuse)
		return
	}
	if s.opts.statusBad {
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if s.opts.closeAfterOpen > 0 {
		time.AfterFunc(s.opts.closeAfterOpen, func() { _ = conn.Close() })
	}
	if s.opts.echoDelay > 0 {
		time.Sleep(s.opts.echoDelay)
	}
	if s.opts.corrupt {
		buf := make([]byte, 32*1024)
		for {
			n, err := br.Read(buf)
			if n > 0 {
				buf[0] ^= 0xff
				if werr := writeAll(conn, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	_, _ = io.Copy(conn, br)
}

func baseConfig(mode Mode, target string) Config {
	return Config{
		Mode:      mode,
		Target:    target,
		Seed:      7,
		Timeout:   2 * time.Second,
		Drain:     500 * time.Millisecond,
		Lead:      10 * time.Millisecond,
		SetGC:     true,
		GCPercent: -1,
	}
}

func TestS1Success(t *testing.T) {
	srv := startS1Server(t, s1Opts{})
	cfg := baseConfig(ModeS1, srv.addr())
	cfg.Rate = 2000
	cfg.Duration = 300 * time.Millisecond
	cfg.Conns = 16
	cfg.BodySize = 1024
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Scheduled != 600 || res.Success != 600 || res.Errors.Total() != 0 || res.Missed != 0 || res.Unfinished != 0 {
		t.Fatalf("S1 result: scheduled=%d started=%d success=%d errors=%+v missed=%d unfinished=%d latency=%+v",
			res.Scheduled, res.Started, res.Success, res.Errors, res.Missed, res.Unfinished, res.Latency)
	}
	if res.Latency.Count != 600 || res.Latency.P50Ms <= 0 || res.Latency.P99Ms < res.Latency.P50Ms {
		t.Errorf("latency summary = %+v", res.Latency)
	}
	if len(res.Workers) != 16 {
		t.Fatalf("workers = %d, want 16", len(res.Workers))
	}
	var workerSuccess int64
	for _, w := range res.Workers {
		workerSuccess += w.Success
	}
	if workerSuccess != 600 {
		t.Errorf("sum worker success = %d, want 600", workerSuccess)
	}
	threadCPU := 0.0
	for _, th := range res.ThreadCPUs {
		if th.ThreadID <= 0 || th.CPUSeconds <= 0 {
			t.Errorf("bad thread CPU entry: %+v", th)
		}
		threadCPU += th.CPUSeconds
	}
	if len(res.ThreadCPUs) == 0 || threadCPU <= 0 || res.ProcessCPUSeconds <= 0 || res.SchedulerCPUSeconds <= 0 {
		t.Errorf("CPU accounting missing: process=%g scheduler=%g threads=%+v", res.ProcessCPUSeconds, res.SchedulerCPUSeconds, res.ThreadCPUs)
	}
	if srv.requests.Load() != 600 {
		t.Errorf("server saw %d requests, want 600", srv.requests.Load())
	}
}

func pipeDial(t *testing.T, handle func(net.Conn)) func(context.Context, string, time.Duration) (net.Conn, error) {
	var handlers sync.WaitGroup
	t.Cleanup(handlers.Wait)
	return func(context.Context, string, time.Duration) (net.Conn, error) {
		client, server := net.Pipe()
		handlers.Go(func() { handle(server) })
		return client, nil
	}
}

func virtualWaitSlot(target time.Time) {
	if d := time.Until(target); d > 0 {
		time.Sleep(d)
	}
}

func TestS1DirectTokenOncePerSocket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &s1Server{opts: s1Opts{requireToken: true}, tokens: make(map[string]bool)}
		cfg := baseConfig(ModeS1, "pipe:0")
		cfg.Rate = 1000
		cfg.Duration = 200 * time.Millisecond
		cfg.Conns = 8
		cfg.DirectToken = true
		cfg.dial = pipeDial(t, srv.handle)
		cfg.waitSlot = virtualWaitSlot
		res, err := Run(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if res.Success != 200 || res.Errors.Total() != 0 || srv.violations.Load() != 0 {
			t.Fatalf("direct-token run: success=%d errors=%+v violations=%d", res.Success, res.Errors, srv.violations.Load())
		}
		if got := srv.tokenCount(); got != 8 {
			t.Errorf("distinct tokens = %d, want one per persistent socket = 8", got)
		}

		plain := &s1Server{opts: s1Opts{requireToken: true}, tokens: make(map[string]bool)}
		cfg.DirectToken = false
		cfg.dial = pipeDial(t, plain.handle)
		res, err = Run(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if res.Success != 0 || res.Errors.Status != 200 || plain.violations.Load() == 0 {
			t.Fatalf("missing-token run: success=%d errors=%+v violations=%d", res.Success, res.Errors, plain.violations.Load())
		}
	})
}

func TestErrorClasses(t *testing.T) {
	cases := []struct {
		name     string
		srvOpts  s1Opts
		timeout  time.Duration
		check    func(Errors) int64
		rate     float64
		duration time.Duration
	}{
		{"connect", s1Opts{}, 30 * time.Millisecond, func(e Errors) int64 { return e.Connect }, 20, 100 * time.Millisecond},
		{"status", s1Opts{mode: "status500"}, 500 * time.Millisecond, func(e Errors) int64 { return e.Status }, 100, 100 * time.Millisecond},
		{"reset", s1Opts{mode: "reset"}, 500 * time.Millisecond, func(e Errors) int64 { return e.Reset }, 100, 100 * time.Millisecond},
		{"short_body", s1Opts{mode: "shortbody"}, 500 * time.Millisecond, func(e Errors) int64 { return e.ShortBody }, 100, 100 * time.Millisecond},
		{"bad_hash", s1Opts{mode: "badhash"}, 500 * time.Millisecond, func(e Errors) int64 { return e.BadHash }, 100, 100 * time.Millisecond},
		{"timeout", s1Opts{mode: "timeout"}, 60 * time.Millisecond, func(e Errors) int64 { return e.Timeout }, 20, 100 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := baseConfig(ModeS1, "pipe:0")
				cfg.Rate = tc.rate
				cfg.Duration = tc.duration
				cfg.Conns = 4
				cfg.Timeout = tc.timeout
				cfg.Drain = 400 * time.Millisecond
				if tc.name == "connect" {
					cfg.dial = func(context.Context, string, time.Duration) (net.Conn, error) {
						return nil, net.ErrClosed
					}
				} else {
					srv := &s1Server{opts: tc.srvOpts, tokens: make(map[string]bool)}
					cfg.dial = pipeDial(t, srv.handle)
				}
				cfg.waitSlot = virtualWaitSlot
				res, err := Run(t.Context(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				if res.Success != 0 {
					t.Errorf("success = %d, want 0", res.Success)
				}
				want := res.Scheduled
				if got := tc.check(res.Errors); got != want && tc.name != "timeout" {
					t.Errorf("%s errors = %d (%+v), want %d", tc.name, got, res.Errors, want)
				}
				if tc.name == "timeout" && res.Errors.Timeout == 0 {
					t.Errorf("timeout errors = 0 (%+v)", res.Errors)
				}

			})
		})
	}
}

func TestTooManySourcesAreRefused(t *testing.T) {
	for sources, ok := range map[int]bool{-1: false, 0: true, 250: true, 251: false} {
		cfg := baseConfig(ModeS2, "127.0.0.1:1")
		cfg.Sources, cfg.Duration = sources, time.Second
		if err := cfg.normalize(); (err == nil) != ok {
			t.Errorf("%d addresses: %v", sources, err)
		}
	}
}

func TestS2ComesFromSeveralAddresses(t *testing.T) {
	var mu sync.Mutex
	for sources, want := range map[int]int{0: 1, 3: 3} {
		seen := map[string]bool{}
		srv := startEchoServer(t, echoOpts{from: func(a net.Addr) {
			mu.Lock()
			defer mu.Unlock()
			seen[a.(*net.TCPAddr).IP.String()] = true
		}})
		cfg := baseConfig(ModeS2, srv.addr())
		cfg.Rate, cfg.Duration, cfg.Workers, cfg.Sources = 500, 100*time.Millisecond, 6, sources
		res, err := Run(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		if res.Success != 50 || len(seen) != want || !seen["127.0.0.1"] {
			t.Errorf("%d sources: %d of 50 tunnels from %v", sources, res.Success, seen)
		}
		mu.Unlock()
	}
}

func TestS2ConnectEcho(t *testing.T) {
	srv := startEchoServer(t, echoOpts{})
	cfg := baseConfig(ModeS2, srv.addr())
	cfg.Rate = 500
	cfg.Duration = 200 * time.Millisecond
	cfg.Workers = 16
	cfg.BodySize = 64
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Scheduled != 100 || res.Success != 100 || res.Errors.Total() != 0 || res.Missed != 0 || res.Unfinished != 0 {
		t.Fatalf("S2: scheduled=%d success=%d errors=%+v missed=%d unfinished=%d", res.Scheduled, res.Success, res.Errors, res.Missed, res.Unfinished)
	}
	if res.Latency.Count != 100 || res.Latency.P50Ms <= 0 {
		t.Errorf("S2 latency = %+v", res.Latency)
	}

	badStatus := startEchoServer(t, echoOpts{statusBad: true})
	cfg = baseConfig(ModeS2, badStatus.addr())
	cfg.Rate, cfg.Duration, cfg.Workers = 100, 100*time.Millisecond, 4
	res, err = Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Success != 0 || res.Errors.Status != res.Scheduled {
		t.Errorf("S2 bad CONNECT status: success=%d errors=%+v scheduled=%d", res.Success, res.Errors, res.Scheduled)
	}

	corrupt := startEchoServer(t, echoOpts{corrupt: true})
	cfg = baseConfig(ModeS2, corrupt.addr())
	cfg.Rate, cfg.Duration, cfg.Workers = 100, 100*time.Millisecond, 4
	res, err = Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Success != 0 || res.Errors.BadHash != res.Scheduled {
		t.Errorf("S2 corrupt echo: success=%d errors=%+v scheduled=%d", res.Success, res.Errors, res.Scheduled)
	}
}

func TestS2FailedTunnels(t *testing.T) {
	for name, tc := range map[string]struct {
		answer string
		lost   bool
	}{
		"lost upstream":  {"HTTP/1.1 502 Bad Gateway\r\nProxy-Status: spnego-proxy; error=connection_terminated; details=\"x\"\r\nContent-Length: 0\r\n\r\n", true},
		"refused":        {"HTTP/1.1 502 Bad Gateway\r\nProxy-Status: spnego-proxy; error=connection_refused\r\nContent-Length: 0\r\n\r\n", false},
		"in the details": {"HTTP/1.1 502 Bad Gateway\r\nProxy-Status: spnego-proxy; error=dns_error; details=\"error=connection_terminated\"\r\n\r\n", false},
		"no reason":      {"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n", false},
		"another status": {"HTTP/1.1 504 Gateway Timeout\r\nProxy-Status: spnego-proxy; error=connection_terminated\r\nContent-Length: 0\r\n\r\n", false},
		"nothing":        {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := startEchoServer(t, echoOpts{refuse: cmp.Or(tc.answer, "\r\n\r\n")})
			cfg := baseConfig(ModeS2, srv.addr())
			cfg.Rate, cfg.Duration, cfg.Workers, cfg.Timeout = 100, 100*time.Millisecond, 4, 3*time.Second
			res, err := Run(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if res.Scheduled == 0 || res.Errors.Total() != res.Scheduled || (int64(len(res.LostTunnels)) == res.Scheduled) != tc.lost || !tc.lost && len(res.LostTunnels) > 0 {
				t.Errorf("scheduled %d, errors %+v, lost %v", res.Scheduled, res.Errors, res.LostTunnels)
			}
			for _, l := range res.LostTunnels {
				if l.Start < res.StartUnixNano || l.End <= l.Start {
					t.Errorf("lost from %d to %d, and the run began at %d", l.Start, l.End, res.StartUnixNano)
				}
			}
			if res.Latency.Count != res.Scheduled || math.Abs(res.Latency.P50Ms-3000) > 30 {
				t.Errorf("latencies %+v, want the time limit for each of %d", res.Latency, res.Scheduled)
			}
		})
	}
}

func TestS4BulkTunnels(t *testing.T) {
	srv := startEchoServer(t, echoOpts{})
	cfg := baseConfig(ModeS4, srv.addr())
	cfg.Tunnels = 4
	cfg.Bytes = 256 << 10
	cfg.Chunk = 4096
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.TunnelsOpened != 4 || res.Success != 4 || res.Errors.Total() != 0 || res.Unfinished != 0 {
		t.Fatalf("S4: opened=%d success=%d unfinished=%d errors=%+v", res.TunnelsOpened, res.Success, res.Unfinished, res.Errors)
	}
	if res.BytesSent != cfg.Bytes || res.BytesReceived != cfg.Bytes {
		t.Errorf("bytes sent=%d recv=%d, want %d each", res.BytesSent, res.BytesReceived, cfg.Bytes)
	}
	if res.BytesPerSecond <= 0 || len(res.Workers) != 8 {
		t.Errorf("S4 throughput=%g workers=%d", res.BytesPerSecond, len(res.Workers))
	}

	corrupt := startEchoServer(t, echoOpts{corrupt: true})
	cfg = baseConfig(ModeS4, corrupt.addr())
	cfg.Tunnels = 2
	cfg.Bytes = 64 << 10
	cfg.Chunk = 4096
	cfg.Timeout = 300 * time.Millisecond
	cfg.Drain = 500 * time.Millisecond
	res, err = Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Success != 0 || res.Errors.Total() == 0 {
		t.Errorf("S4 corrupt: success=%d errors=%+v", res.Success, res.Errors)
	}
}

func TestS5IdleTunnelsProbed(t *testing.T) {
	srv := startEchoServer(t, echoOpts{})
	var phases []string
	cfg := baseConfig(ModeS5, srv.addr())
	cfg.IdleTunnels = 8
	cfg.Hold = 60 * time.Millisecond
	cfg.ProbeSize = 64
	cfg.Progress = func(ev Event) { phases = append(phases, ev.Phase) }
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.TunnelsOpened != 8 || res.TunnelsProbed != 8 || res.TunnelsProbeFailed != 0 || res.Errors.Total() != 0 || res.Unfinished != 0 {
		t.Fatalf("S5: opened=%d probed=%d failed=%d unfinished=%d errors=%+v", res.TunnelsOpened, res.TunnelsProbed, res.TunnelsProbeFailed, res.Unfinished, res.Errors)
	}
	if len(phases) != 4 || phases[0] != "opened" || phases[1] != "idle" || phases[2] != "active" || phases[3] != "probed" {
		t.Errorf("phases = %v", phases)
	}
	if res.Latency.Count != 8 {
		t.Errorf("probe latency count = %d, want 8", res.Latency.Count)
	}

	dropped := startEchoServer(t, echoOpts{closeAfterOpen: 20 * time.Millisecond})
	cfg = baseConfig(ModeS5, dropped.addr())
	cfg.IdleTunnels = 4
	cfg.Hold = 100 * time.Millisecond
	cfg.ProbeSize = 64
	res, err = Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.TunnelsOpened != 4 || res.TunnelsProbed != 0 || res.TunnelsProbeFailed != 4 || res.Errors.Total() != 4 {
		t.Errorf("S5 dropped: opened=%d probed=%d failed=%d errors=%+v", res.TunnelsOpened, res.TunnelsProbed, res.TunnelsProbeFailed, res.Errors)
	}
}

func TestConstantDelayP99(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &s1Server{opts: s1Opts{delay: 5 * time.Millisecond}}
		cfg := baseConfig(ModeS1, "test:80")
		cfg.Rate, cfg.Duration, cfg.Conns, cfg.BodySize = 100, 2*time.Second, 16, 1024
		var slots int
		cfg.waitSlot = func(target time.Time) {
			slots++
			late := time.Millisecond
			if slots%25 == 0 {
				late = 4 * time.Millisecond
			}
			time.Sleep(time.Until(target) + late)
		}
		cfg.dial = pipeDial(t, srv.handle)

		oldGC := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(oldGC)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		res, err := Run(t.Context(), cfg)
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Fatal(err)
		}
		if res.Success != 200 || res.Errors.Total() != 0 || res.Missed != 0 || res.Unfinished != 0 {
			t.Fatalf("constant-delay run: success=%d/%d errors=%+v missed=%d unfinished=%d", res.Success, res.Scheduled, res.Errors, res.Missed, res.Unfinished)
		}
		if after.NumGC != before.NumGC {
			t.Errorf("generator collected %d GC cycles with GC disabled", after.NumGC-before.NumGC)
		}
		if p := res.Latency.P50Ms; p < 5 || p > 8 {
			t.Errorf("p50 %.3f ms outside 5 to 8 ms", p)
		}
		if p := res.Latency.P99Ms; p < 8 || p > 10 {
			t.Errorf("p99 %.3f ms outside 8 to 10 ms", p)
		}
	})
}

func TestStandstillCountsForEveryRequestThatWasDue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		from := time.Now().Add(time.Second)
		until := from.Add(200 * time.Millisecond)
		srv := &s1Server{opts: s1Opts{stall: func() {
			if !time.Now().Before(from) {
				time.Sleep(time.Until(until))
			}
		}}}
		cfg := baseConfig(ModeS1, "test:80")
		cfg.Rate, cfg.Duration, cfg.Conns, cfg.BodySize = 1000, 2*time.Second, 16, 1024
		cfg.waitSlot, cfg.dial = virtualWaitSlot, pipeDial(t, srv.handle)
		res, err := Run(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if res.Success != 2000 || res.Missed != 0 {
			t.Fatalf("success %d, missed %d", res.Success, res.Missed)
		}
		// 200 of the 2,000 requests were due in the 200 ms, one in each.
		if l := res.Latency; l.P50Ms > 1 || math.Abs(l.P99Ms-180) > 3 || math.Abs(l.MaxMs-200) > 2 {
			t.Errorf("latencies %+v, want a p99 of 180 ms and a largest of 200 ms", l)
		}
	})
}

func TestS2WithoutAProxy(t *testing.T) {
	srv, err := upstream.Start("")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cfg := baseConfig(ModeS2, srv.Addr)
	cfg.Duration, cfg.Workers, cfg.BodySize, cfg.DirectToken = 200*time.Millisecond, 8, 64, true
	res, err := Run(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Success < 100 || res.Success != res.Scheduled || res.ThroughputRPS < 500 || res.Latency.P50Ms <= 0 || res.Latency.MaxMs > 200 {
		t.Errorf("saturated: %d of %d tunnels, %.0f/s, latencies %+v", res.Success, res.Scheduled, res.ThroughputRPS, res.Latency)
	}
	if st := srv.Stats(); st.Connects != res.Success || len(st.Violations) != 0 {
		t.Errorf("the upstream saw %d tunnels and the violations %v", st.Connects, st.Violations)
	}
}

func TestS5PacesUnansweredDials(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var inFlight, maxFlight atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, "CONNECT ") {
					return
				}
				for {
					h, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if h == "\r\n" || h == "\n" {
						break
					}
				}
				n := inFlight.Add(1)
				for {
					m := maxFlight.Load()
					if n <= m || maxFlight.CompareAndSwap(m, n) {
						break
					}
				}
				time.Sleep(15 * time.Millisecond)
				inFlight.Add(-1)
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				buf := make([]byte, 4096)
				for {
					n, err := br.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	cfg := baseConfig(ModeS5, ln.Addr().String())
	cfg.IdleTunnels = 80
	cfg.Hold = 10 * time.Millisecond
	cfg.ProbeSize = 64
	cfg.Timeout = 2 * time.Second
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.TunnelsOpened != 80 || res.TunnelsProbed != 80 {
		t.Fatalf("opened=%d probed=%d, want 80 each", res.TunnelsOpened, res.TunnelsProbed)
	}
	if got := maxFlight.Load(); got > 32 || got < 2 {
		t.Fatalf("max unanswered dials = %d, want at most 32 and more than 1", got)
	}
}
