package load

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bulk"
)

func runS4(ctx context.Context, cfg *Config, res *Result) error {
	emit(cfg, Event{Phase: "measure_start", UnixNano: time.Now().UnixNano()})
	var (
		errorsMu sync.Mutex
		errs     Errors
		opened   atomic.Int64
		success  atomic.Int64
		sent     atomic.Int64
		recv     atomic.Int64
	)
	recordErr := func(kind string) {
		if kind == "" {
			return
		}
		errorsMu.Lock()
		errs.add(kind)
		errorsMu.Unlock()
	}
	stats := make([]WorkerCPU, 2*cfg.Tunnels)
	for i := range stats {
		stats[i].Worker = i
	}
	start := time.Now()
	stalls := newStallTracker()
	stalls.start(start)
	var wg sync.WaitGroup
	for i := 0; i < cfg.Tunnels; i++ {
		target := cfg.Bytes / int64(cfg.Tunnels)
		if int64(i) < cfg.Bytes%int64(cfg.Tunnels) {
			target++
		}
		wg.Add(1)
		go func(idx int, targetBytes int64) {
			defer wg.Done()
			conn, err := dialTCP(ctx, cfg.Target, cfg.Timeout)
			if err != nil {
				recordErr(errorKind(err, "connect"))
				return
			}
			defer conn.Close()
			cr := newConnReader(conn, 64*1024)
			setDeadline(conn, cfg.Timeout)
			wbuf := make([]byte, 0, 128)
			req := buildConnectRequest(wbuf, cfg.ConnectHost)
			if err := writeAll(conn, req); err != nil {
				recordErr(errorKind(err, "write"))
				return
			}
			if _, kind, _ := readHeaderOnly(cr); kind != "" {
				recordErr(kind)
				return
			}
			_ = conn.SetDeadline(time.Time{})
			opened.Add(1)
			if targetBytes == 0 {
				success.Add(1)
				return
			}

			var failed atomic.Bool
			fail := func(kind string) {
				if failed.CompareAndSwap(false, true) {
					recordErr(kind)
					_ = conn.Close()
				}
			}
			chunk := cfg.Chunk
			if chunk < 32 {
				chunk = 32
			}
			stream := bulk.NewStream(seedFor(cfg.Seed, int64(idx)), chunk)
			var wgDir sync.WaitGroup
			wgDir.Add(2)

			// The writer sends WriteChunks chunks with each call, each with its tag.
			go func() {
				defer wgDir.Done()
				var w bulk.Writer
				for off := int64(0); off < targetBytes; {
					n := int(min(int64(chunk)*int64(cfg.WriteChunks), targetBytes-off))
					_ = conn.SetWriteDeadline(time.Now().Add(cfg.Timeout))
					if err := w.Write(conn, nil, &stream, off, n); err != nil {
						fail(errorKind(err, "write"))
						return
					}
					sent.Add(int64(n))
					stalls.observe(time.Now())
					off += int64(n)
				}
			}()

			// The reader compares every byte with the one that was sent there.
			go func() {
				defer wgDir.Done()
				buf := make([]byte, bulk.ReadSize)
				early := cr.buf[cr.r:cr.w]
				var due int64 // where the next chunk gets its own time
				for off := int64(0); off < targetBytes; {
					n := copy(buf, early)
					early = early[n:]
					if off >= due {
						_ = conn.SetReadDeadline(time.Now().Add(cfg.Timeout))
						due = off - off%int64(chunk) + int64(chunk)
					}
					if n == 0 {
						var err error
						if n, err = conn.Read(buf); err != nil {
							fail(errorKind(err, "body"))
							return
						}
					}
					if int64(n) > targetBytes-off || !stream.Matches(buf[:n], off) {
						fail("bad_hash")
						return
					}
					recv.Add(int64(n))
					stalls.observe(time.Now())
					off += int64(n)
				}
				// Bytes that a proxy sends twice at the very end come at once.
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
				n, err := conn.Read(buf)
				switch {
				case n > 0:
					fail("bad_hash")
				case !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded):
					fail(errorKind(err, "body"))
				}
			}()

			wgDir.Wait()
			if !failed.Load() {
				success.Add(1)
			}
		}(i, target)
	}
	wg.Wait()
	end := time.Now()
	stalls.finish(end)
	errorsMu.Lock()
	res.Errors = errs
	errorsMu.Unlock()
	res.TunnelsOpened = opened.Load()
	res.Success = success.Load()
	res.BytesSent = sent.Load()
	res.BytesReceived = recv.Load()
	res.StallsOver100ms = stalls.total()
	res.Unfinished = res.TunnelsOpened - res.Success
	if res.Unfinished < 0 {
		res.Unfinished = 0
	}
	res.WallSeconds = end.Sub(start).Seconds()
	if res.WallSeconds > 0 {
		res.BytesPerSecond = float64(res.BytesReceived) / res.WallSeconds
	}
	res.Workers = stats
	res.Latency = LatencySummary{}
	return nil
}
