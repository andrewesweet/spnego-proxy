package load

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/upstream"
)

type scServer struct {
	ln        net.Listener
	mode      string
	delay     time.Duration
	busyDelay bool
	fault     func() (time.Duration, bool)
	requests  atomic.Int64
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
}

func startSCServer(t *testing.T, mode string, delay time.Duration, busyDelay bool) *scServer {
	t.Helper()
	return startSCServerFault(t, mode, delay, busyDelay, nil)
}

func startSCServerFault(t *testing.T, mode string, delay time.Duration, busyDelay bool, fault func() (time.Duration, bool)) *scServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &scServer{ln: ln, mode: mode, delay: delay, busyDelay: busyDelay, fault: fault, conns: map[net.Conn]struct{}{}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns[c] = struct{}{}
			s.mu.Unlock()
			go s.handle(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
	})
	return s
}

func (s *scServer) addr() string { return s.ln.Addr().String() }

func (s *scServer) handle(conn net.Conn) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()
	br := bufio.NewReaderSize(conn, 64*1024)
	bw := bufio.NewWriterSize(conn, 64*1024)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" || line == "\n" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return
		}
		method, target := fields[0], fields[1]
		contentLength := 0
		for {
			h, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if h == "\r\n" || h == "\n" {
				break
			}
			if strings.HasPrefix(strings.ToLower(h), "content-length:") {
				if i := strings.IndexByte(h, ':'); i >= 0 {
					contentLength, _ = strconv.Atoi(strings.TrimSpace(h[i+1:]))
				}
			}
		}
		path := target
		if i := strings.Index(path, "://"); i >= 0 {
			rest := path[i+3:]
			if j := strings.IndexByte(rest, '/'); j >= 0 {
				path = rest[j:]
			}
		}
		query := ""
		if i := strings.IndexByte(path, '?'); i >= 0 {
			query = path[i+1:]
			path = path[:i]
		}
		seed := uint64(1)
		for _, part := range strings.Split(query, "&") {
			if strings.HasPrefix(part, "seed=") {
				seed, _ = strconv.ParseUint(part[5:], 10, 64)
			}
		}
		delay := s.delay
		corrupt := s.mode == "corruptdownload"
		if s.fault != nil {
			delay, corrupt = s.fault()
		}
		if delay > 0 {
			if s.busyDelay {
				until := time.Now().Add(delay)
				for time.Now().Before(until) {
				}
			} else {
				time.Sleep(delay)
			}
		}
		switch {
		case method == "GET" && strings.HasPrefix(path, "/bytes/"):
			n, _ := strconv.Atoi(path[len("/bytes/"):])
			if n <= 0 {
				n = 1
			}
			body := make([]byte, n)
			fillBase(body, seed)
			sum := sha256.Sum256(body)
			if corrupt && n > 0 {
				body[n/2] ^= 0xff
			}
			fmt.Fprintf(bw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nX-Body-SHA256: %s\r\n\r\n", n, hex.EncodeToString(sum[:]))
			_, _ = bw.Write(body)
			if err := bw.Flush(); err != nil {
				return
			}
			s.requests.Add(1)
		case method == "POST" && path == "/hash":
			body := make([]byte, contentLength)
			if _, err := io.ReadFull(br, body); err != nil {
				return
			}
			sum := sha256.Sum256(body)
			if s.mode == "corruptupload" {
				sum[0] ^= 0xff
			}
			fmt.Fprintf(bw, "HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n%s", hex.EncodeToString(sum[:]))
			if err := bw.Flush(); err != nil {
				return
			}
			s.requests.Add(1)
		case method == "GET" && strings.HasPrefix(path, "/stream/"):
			n, _ := strconv.Atoi(path[len("/stream/"):])
			if n <= 0 {
				n = 1
			}
			fmt.Fprintf(bw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", n)
			if err := bw.Flush(); err != nil {
				return
			}
			buf := make([]byte, 64*1024)
			corrupted := false
			state := streamSeedState(seed)
			for off := int64(0); off < int64(n); {
				m := int64(len(buf))
				if int64(n)-off < m {
					m = int64(n) - off
				}
				fillStreamRange(buf[:m], state, off)
				if s.mode == "corruptstream" && !corrupted && m > 0 {
					buf[0] ^= 0xff
					corrupted = true
				}
				if _, err := bw.Write(buf[:m]); err != nil {
					return
				}
				off += m
			}
			if err := bw.Flush(); err != nil {
				return
			}
			s.requests.Add(1)
		default:
			if s.mode == "corruptdownload" || s.mode == "corruptupload" || s.mode == "corruptstream" {
				return
			}
			_, _ = bw.WriteString("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
			_ = bw.Flush()
			return
		}
	}
}

func TestS3DownloadAndUpload(t *testing.T) {
	srv := startSCServer(t, "", 0, false)
	for _, upload := range []bool{false, true} {
		name := "download"
		if upload {
			name = "upload"
		}
		t.Run(name, func(t *testing.T) {
			cfg := baseConfig(ModeS3, srv.addr())
			cfg.Upload = upload
			cfg.Conns = 4
			cfg.BodySize = 32 * 1024
			cfg.Duration = 120 * time.Millisecond
			cfg.Rate = 40 // schedule a fixed number even if a stall spans the window
			cfg.Timeout = time.Second
			cfg.WarmupRequests = 1
			res, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if res.Success == 0 || res.Errors.Total() != 0 || res.WarmupErrors != 0 || res.Unfinished != 0 {
				t.Fatalf("%s: success=%d errors=%+v warmup=%d unfinished=%d", name, res.Success, res.Errors, res.WarmupErrors, res.Unfinished)
			}
			want := res.Success * int64(cfg.BodySize)
			if upload && res.BytesSent != want {
				t.Errorf("%s bytes sent=%d want %d", name, res.BytesSent, want)
			}
			if !upload && res.BytesReceived != want {
				t.Errorf("%s bytes received=%d want %d", name, res.BytesReceived, want)
			}
		})
	}
}

func TestS3NoticesCorruptBody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mode   string
		upload bool
	}{
		{"download", "corruptdownload", false},
		{"upload", "corruptupload", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := startSCServer(t, tc.mode, 0, false)
			cfg := baseConfig(ModeS3, srv.addr())
			cfg.Upload = tc.upload
			cfg.Conns = 2
			cfg.BodySize = 32 * 1024
			cfg.Duration = 80 * time.Millisecond
			cfg.Rate = 25 // two scheduled transfers, independent of host speed
			cfg.Timeout = 500 * time.Millisecond
			res, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if res.Success != 0 || res.Errors.BadHash == 0 {
				t.Fatalf("%s corrupt: success=%d errors=%+v", tc.name, res.Success, res.Errors)
			}
		})
	}
}

func TestS6SlowReadersHeldAndVerified(t *testing.T) {
	srv := startSCServer(t, "", 0, false)
	cfg := baseConfig(ModeS6, srv.addr())
	cfg.Rate = 80
	cfg.Duration = 150 * time.Millisecond
	cfg.Conns = 4
	cfg.Timeout = time.Second
	cfg.Drain = 300 * time.Millisecond
	cfg.SlowReaders = 2
	cfg.SlowRate = 1024
	cfg.SlowBody = 64 * 1024
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.SlowReaders != 2 || res.SlowRequests != 2 || res.SlowErrors.Total() != 0 || res.SlowFinished != 0 {
		t.Fatalf("slow state: readers=%d requests=%d errors=%+v finished=%d", res.SlowReaders, res.SlowRequests, res.SlowErrors, res.SlowFinished)
	}
	if res.SlowBytes <= 0 || res.SlowBytes > int64(2*cfg.SlowBody) {
		t.Fatalf("slow bytes = %d", res.SlowBytes)
	}
	if res.Errors.Total() != 0 || res.Success == 0 {
		t.Errorf("fast load: success=%d errors=%+v", res.Success, res.Errors)
	}
}

func TestS6NoticesEarlySlowReader(t *testing.T) {
	srv := startSCServer(t, "", 0, false)
	cfg := baseConfig(ModeS6, srv.addr())
	cfg.Rate = 80
	cfg.Duration = 150 * time.Millisecond
	cfg.Conns = 4
	cfg.Timeout = time.Second
	cfg.Drain = 300 * time.Millisecond
	cfg.SlowReaders = 2
	cfg.SlowRate = 4096
	cfg.SlowBody = 512
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.SlowFinished != 2 {
		t.Fatalf("slow finished = %d, want 2", res.SlowFinished)
	}
}

func TestS6NoticesCorruptStream(t *testing.T) {
	srv := startSCServer(t, "corruptstream", 0, false)
	cfg := baseConfig(ModeS6, srv.addr())
	cfg.Rate = 80
	cfg.Duration = 120 * time.Millisecond
	cfg.Conns = 2
	cfg.Timeout = time.Second
	cfg.Drain = 300 * time.Millisecond
	cfg.SlowReaders = 2
	cfg.SlowRate = 4096
	cfg.SlowBody = 64 * 1024
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.SlowErrors.BadHash != 2 {
		t.Fatalf("slow bad_hash = %d, want 2 (errors=%+v)", res.SlowErrors.BadHash, res.SlowErrors)
	}
}

func TestS7StepsAndRecovery(t *testing.T) {
	// A pause on the host can swallow a whole 50 ms step. Drive the
	// scheduler and the server with the same clock as the stall cases.
	synctest.Test(t, func(t *testing.T) {
		srv := &scServer{delay: time.Millisecond}
		cfg := baseConfig(ModeS7, "pipe:0")
		cfg.dial = pipeDial(t, srv.handle)
		cfg.waitSlot = virtualWaitSlot
		cfg.Rate = 1000
		cfg.Conns = 16
		cfg.StepDuration = 50 * time.Millisecond
		cfg.FinalDuration = 2 * time.Second
		cfg.Timeout = 5 * time.Second
		cfg.Drain = 300 * time.Millisecond
		res, err := Run(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Steps) != 5 {
			t.Fatalf("steps = %d, want 5", len(res.Steps))
		}
		wantNames := []string{"0.5x", "1x", "1.5x", "2x", "0.5x-return"}
		for i, st := range res.Steps {
			if st.Name != wantNames[i] || st.Rate <= 0 || st.Scheduled == 0 || st.Success == 0 {
				t.Errorf("step %d = %+v", i, st)
			}
		}
		if !res.Recovered || res.RecoveryMs <= 0 {
			t.Errorf("healthy server: recovered=%t after %g ms", res.Recovered, res.RecoveryMs)
		}
		if res.Steps[3].GoodputRPS <= 0 {
			t.Errorf("2x goodput = %g", res.Steps[3].GoodputRPS)
		}
	})
}

func TestS7NoticesNeverRecovered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		srv := &scServer{fault: func() (time.Duration, bool) {
			if time.Since(start) > 320*time.Millisecond {
				return 3 * time.Second, false
			}
			return time.Millisecond, false
		}}
		cfg := baseConfig(ModeS7, "pipe:0")
		cfg.dial = pipeDial(t, srv.handle)
		cfg.waitSlot = virtualWaitSlot
		cfg.Rate = 40
		cfg.Conns = 4
		cfg.StepDuration = 80 * time.Millisecond
		cfg.FinalDuration = 1600 * time.Millisecond
		cfg.Timeout = 400 * time.Millisecond
		cfg.Drain = 300 * time.Millisecond
		res, err := Run(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if res.Recovered {
			t.Fatalf("recovered while the proxy stopped answering: recovery_ms=%g", res.RecoveryMs)
		}
		if res.RecoveryMs != 1600 {
			t.Errorf("recovery_ms = %g without a recovery, want the whole phase", res.RecoveryMs)
		}
		if len(res.Steps) != 5 || res.Steps[3].GoodputRPS <= 0 {
			t.Errorf("steps = %+v", res.Steps)
		}
	})
}

func TestS7ProbeRecoveryAfterStall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		srv := &scServer{fault: func() (time.Duration, bool) {
			el := time.Since(start)
			if el > 390*time.Millisecond && el < 1390*time.Millisecond {
				return time.Second, false
			}
			return 10 * time.Millisecond, false
		}}
		cfg := baseConfig(ModeS7, "pipe:0")
		cfg.dial = pipeDial(t, srv.handle)
		cfg.waitSlot = virtualWaitSlot
		cfg.Rate = 100
		cfg.Conns = 4
		cfg.StepDuration = 100 * time.Millisecond
		cfg.FinalDuration = 2500 * time.Millisecond
		cfg.Timeout = 2 * time.Second
		cfg.Drain = 500 * time.Millisecond
		res, err := Run(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Recovered {
			t.Fatalf("probe did not recover after the stall: recovery_ms=%g", res.RecoveryMs)
		}
		if res.RecoveryMs < 700 || res.RecoveryMs > 1900 {
			t.Fatalf("recovery_ms=%g, want about the 1 s stall plus 10 probes", res.RecoveryMs)
		}
	})
}

func TestS7WrongBodiesUnderOverload(t *testing.T) {
	start := time.Now()
	srv := startSCServerFault(t, "", 0, false, func() (time.Duration, bool) {
		if time.Since(start) > 150*time.Millisecond {
			return 0, true
		}
		return 0, false
	})
	cfg := baseConfig(ModeS7, srv.addr())
	cfg.Rate = 200
	cfg.Conns = 4
	cfg.StepDuration = 100 * time.Millisecond
	cfg.FinalDuration = 800 * time.Millisecond
	cfg.Timeout = time.Second
	cfg.Drain = 500 * time.Millisecond
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Errors.BadHash == 0 {
		t.Fatalf("corrupt overload bodies were not counted: errors=%+v", res.Errors)
	}
}

func TestS7NotOfferedIsSeparateFromProxyErrors(t *testing.T) {
	srv := startSCServer(t, "", 80*time.Millisecond, false)
	cfg := baseConfig(ModeS7, srv.addr())
	cfg.Rate = 100
	cfg.Conns = 1
	cfg.StepDuration = 100 * time.Millisecond
	cfg.FinalDuration = 500 * time.Millisecond
	cfg.Timeout = 2 * time.Second
	cfg.Drain = 500 * time.Millisecond
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.NotOffered == 0 || res.Steps[0].NotOffered == 0 {
		t.Fatalf("no not_offered arrivals: total=%d steps=%+v", res.NotOffered, res.Steps)
	}
	if res.Errors.Connect != 0 && res.NotOffered != 0 {
		// Both may occur on a busy host; the counts must stay separate.
		if res.Errors.Total() < res.Errors.Connect {
			t.Fatalf("error total excludes classes: %+v", res.Errors)
		}
	}
	if res.Steps[0].Refused+res.Steps[0].Failed+res.Steps[0].NotOffered != res.Steps[0].Errors.Total()+res.Steps[0].NotOffered {
		t.Errorf("step counts mismatch: %+v", res.Steps[0])
	}
}

func TestUpstreamStreamPatternMatches(t *testing.T) {
	srv, err := upstream.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET http://any/stream/70000?seed=42 HTTP/1.1\r\nHost: any\r\nProxy-Authorization: Negotiate tok-stream-pattern\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReaderSize(conn, 4096)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, " 200 ") {
		t.Fatalf("status line %q err=%v", line, err)
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if h == "\r\n" || h == "\n" {
			break
		}
	}
	body := make([]byte, 70000)
	if _, err := io.ReadFull(br, body); err != nil {
		t.Fatal(err)
	}
	want := make([]byte, len(body))
	fillStreamRange(want, streamSeedState(42), 0)
	if !bytes.Equal(body, want) {
		t.Fatal("upstream stream bytes do not match generator pattern")
	}
}

func TestS7RecoveryRule(t *testing.T) {
	base := time.Now()
	mk := func(offset time.Duration, lat time.Duration, ok bool) s7Probe {
		return s7Probe{target: base.Add(offset), lat: lat, ok: ok}
	}
	var probes []s7Probe
	for i := 0; i < 20; i++ {
		probes = append(probes, mk(time.Duration(i)*20*time.Millisecond, 2*time.Millisecond, true))
	}
	// baseline ends at 400ms, overload ends at 800ms
	for i := 20; i < 40; i++ {
		probes = append(probes, mk(time.Duration(i)*20*time.Millisecond, 8*time.Millisecond, true))
	}
	// ten good probes after overload end
	for i := 40; i < 50; i++ {
		probes = append(probes, mk(time.Duration(i)*20*time.Millisecond, 2*time.Millisecond, true))
	}
	baseEnd := base.Add(400 * time.Millisecond)
	overEnd := base.Add(800 * time.Millisecond)
	rec, ms := s7Recovery(probes, base, baseEnd, overEnd, 2*time.Second)
	if !rec || ms != 180 {
		t.Fatalf("recovery = %v %g ms, want true 180 ms", rec, ms)
	}
	// a failed probe resets the run of ten
	probes[45].ok = false
	rec, ms = s7Recovery(probes, base, baseEnd, overEnd, 2*time.Second)
	if rec {
		t.Fatalf("recovered across a failed probe: %g ms", ms)
	}
}

func TestS5burstOpensAllTunnelsAtOnce(t *testing.T) {
	srv := startEchoServer(t, echoOpts{})
	cfg := baseConfig(ModeS5burst, srv.addr())
	cfg.IdleTunnels = 24
	cfg.Timeout = 2 * time.Second
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.TunnelsOpened != 24 || res.Success != 24 || res.Errors.Total() != 0 {
		t.Fatalf("S5burst opened=%d success=%d errors=%+v", res.TunnelsOpened, res.Success, res.Errors)
	}
	if res.OpenLatency.Count != 24 || res.LastOpenMs <= 0 || res.OpenLatency.P99Ms <= 0 {
		t.Fatalf("S5burst open latency = %+v last=%g", res.OpenLatency, res.LastOpenMs)
	}
}

func TestS1StallCountsGapsNotSlowRequests(t *testing.T) {
	srv := startSCServer(t, "", 120*time.Millisecond, false)
	cfg := baseConfig(ModeS1, srv.addr())
	cfg.Rate = 100
	cfg.Duration = 600 * time.Millisecond
	cfg.Conns = 4
	cfg.BodySize = 1024
	cfg.Timeout = 2 * time.Second
	cfg.Drain = 500 * time.Millisecond
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Success < 8 {
		t.Fatalf("success = %d, want enough completions", res.Success)
	}
	if res.StallsOver100ms <= 0 || res.StallsOver100ms >= res.Success {
		t.Fatalf("stalls = %d with success = %d; want gap count above zero and below the slow request count",
			res.StallsOver100ms, res.Success)
	}
}

func TestS2StallCountsCompletionGaps(t *testing.T) {
	srv := startEchoServer(t, echoOpts{echoDelay: 120 * time.Millisecond})
	cfg := baseConfig(ModeS2, srv.addr())
	cfg.Rate = 50
	cfg.Duration = 500 * time.Millisecond
	cfg.Workers = 4
	cfg.BodySize = 64
	cfg.Timeout = 2 * time.Second
	cfg.Drain = 500 * time.Millisecond
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Success < 4 {
		t.Fatalf("success = %d", res.Success)
	}
	if res.StallsOver100ms <= 0 || res.StallsOver100ms >= res.Success {
		t.Fatalf("stalls = %d with success = %d", res.StallsOver100ms, res.Success)
	}
}

func TestS4StallCountsByteGaps(t *testing.T) {
	srv := startEchoServer(t, echoOpts{echoDelay: 150 * time.Millisecond})
	cfg := baseConfig(ModeS4, srv.addr())
	cfg.Tunnels = 2
	cfg.Bytes = 64 << 10
	cfg.Chunk = 8 << 10
	cfg.Timeout = 2 * time.Second
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Success != 2 {
		t.Fatalf("S4 success = %d, errors=%+v", res.Success, res.Errors)
	}
	if res.StallsOver100ms <= 0 {
		t.Fatalf("S4 byte stall gaps = %d, want at least one", res.StallsOver100ms)
	}
}
