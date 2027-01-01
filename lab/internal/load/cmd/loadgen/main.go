package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

func main() {
	var cfg load.Config
	var gcPercent int
	var gomaxprocs int
	var outPath string
	var mode string
	var hold time.Duration
	var duration time.Duration
	var timeout time.Duration
	var drain time.Duration
	var lead time.Duration
	var maxLateness time.Duration

	flag.StringVar(&mode, "mode", "S1", "S1|S2|S3|S4|S5|S5burst|S6|S7|flow|S1bulk")
	flag.StringVar(&cfg.Target, "target", "", "proxy or upstream host:port")
	flag.StringVar(&cfg.Host, "host", "any", "absolute-form Host authority for S1")
	flag.StringVar(&cfg.ConnectHost, "connect-host", "echo:443", "CONNECT authority")
	flag.Float64Var(&cfg.Rate, "rate", 0, "offered requests per second (S1, S2)")
	flag.DurationVar(&duration, "duration", 0, "schedule duration (S1, S2)")
	flag.IntVar(&cfg.Conns, "conns", 0, "persistent connection workers (S1)")
	flag.IntVar(&cfg.Workers, "workers", 0, "fresh-connection workers (S2)")
	flag.IntVar(&cfg.BodySize, "body", 0, "response body bytes (S1) or echo payload bytes (S2)")
	flag.DurationVar(&timeout, "timeout", 5*time.Second, "per-operation timeout")
	flag.DurationVar(&drain, "drain", 2*time.Second, "drain wait after the last scheduled arrival")
	flag.DurationVar(&lead, "lead", 20*time.Millisecond, "setup lead before the first intended arrival")
	flag.IntVar(&cfg.QueueCap, "queue", 64, "per-worker queued arrivals before counting missed")
	flag.IntVar(&cfg.WarmupRequests, "warmup", 0, "S1 requests per persistent connection before the timed schedule")
	flag.BoolVar(&cfg.DirectToken, "direct-token", false, "send a unique fake token on the first request of every new socket")
	flag.Uint64Var(&cfg.Seed, "seed", 1, "deterministic payload/seed base")
	flag.DurationVar(&maxLateness, "max-lateness", 0, "skip slots later than this (0 keeps them)")
	flag.IntVar(&gcPercent, "gc", -1, "GOGC for the generator (-1 disables GC so pauses cannot reach p99)")
	flag.IntVar(&gomaxprocs, "gomaxprocs", 4, "GOMAXPROCS for the generator")
	flag.IntVar(&cfg.Tunnels, "tunnels", 0, "bulk tunnel count (S4, flow, S1bulk)")
	flag.Int64Var(&cfg.Bytes, "bytes", 0, "total payload bytes per direction (S4)")
	flag.IntVar(&cfg.Chunk, "chunk", 0, "bulk chunk bytes (S4)")
	flag.IntVar(&cfg.IdleTunnels, "idle", 0, "idle tunnel count (S5)")
	flag.DurationVar(&hold, "hold", time.Second, "idle hold duration (S5)")
	flag.IntVar(&cfg.ProbeSize, "probe", 0, "idle probe payload bytes (S5)")
	flag.StringVar(&cfg.Beside, "beside", "", "host:port of the upstream, which S1bulk also asks without the proxy")
	flag.BoolVar(&cfg.Upload, "upload", false, "direction of S3 and flow: upload instead of download")
	flag.IntVar(&cfg.Sources, "sources", 0, "loopback addresses that the tunnels of S2 come from, at most 250; 0 for the usual one")
	flag.BoolVar(&cfg.Both, "both", false, "directions of S3 and flow: half of the connections of S3 upload, and each tunnel of flow carries both")
	flag.IntVar(&cfg.SlowReaders, "slow-readers", 0, "slow readers beside S1 load (S6)")
	flag.IntVar(&cfg.SlowRate, "slow-rate", 0, "bytes per second per slow reader (S6)")
	flag.IntVar(&cfg.SlowBody, "slow-body", 0, "streamed body bytes per slow reader (S6)")
	flag.DurationVar(&cfg.StepDuration, "step", 0, "S7 phase duration")
	flag.DurationVar(&cfg.FinalDuration, "final", 0, "S7 recovery phase duration")
	flag.Func("header", "field line added to every request (S1, S3, S6, S7); repeatable", func(h string) error {
		cfg.Headers = append(cfg.Headers, h)
		return nil
	})
	flag.Func("changing", "add a traceparent field, with a new value for this many requests in a hundred (S1, S6, S7)", func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 100 {
			return errors.New("want 0 to 100")
		}
		cfg.Changing = &n
		return nil
	})
	flag.StringVar(&outPath, "out", "", "optional path to also write the result JSON")
	flag.Parse()

	cfg.Mode = load.Mode(mode)
	cfg.Duration = duration
	cfg.Timeout = timeout
	cfg.Drain = drain
	cfg.Lead = lead
	cfg.MaxLateness = maxLateness
	cfg.Hold = hold
	cfg.SetGC = true
	cfg.GCPercent = gcPercent
	if gomaxprocs > 0 {
		runtime.GOMAXPROCS(gomaxprocs)
	}
	if cfg.Target == "" {
		fmt.Fprintln(os.Stderr, "loadgen: -target is required")
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var outMu sync.Mutex
	enc := json.NewEncoder(os.Stdout)
	cfg.Progress = func(ev load.Event) {
		if ev.Type == "" {
			ev.Type = "event"
		}
		outMu.Lock()
		_ = enc.Encode(ev)
		outMu.Unlock()
		if ev.Phase == "measure_start" {
			time.Sleep(50 * time.Millisecond)
		}
	}

	res, err := load.Run(ctx, cfg)
	if res != nil {
		if cfg.Progress != nil {
			cfg.Progress(load.Event{Type: "event", Phase: "measure_end", UnixNano: time.Now().UnixNano()})
			if st, serr := os.Stdin.Stat(); serr == nil && st.Mode()&os.ModeCharDevice == 0 {
				_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
			}
		}
		res.Type = "result"
		outMu.Lock()
		_ = enc.Encode(res)
		outMu.Unlock()
		if outPath != "" {
			data, merr := json.MarshalIndent(res, "", "  ")
			if merr == nil {
				_ = os.WriteFile(outPath, append(data, '\n'), 0o644)
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "loadgen:", err)
		os.Exit(1)
	}
}
