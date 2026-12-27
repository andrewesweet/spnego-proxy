package load

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

func runS4(ctx context.Context, cfg *Config, res *Result) error {
	emit(cfg, Event{Phase: "measure_start", UnixNano: time.Now().UnixNano()})
	if cfg.Bytes < int64(cfg.Tunnels) {
		// Very small targets still open every tunnel; the remainder is spread
		// one byte at a time.
	}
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
				stats[2*idx] = WorkerCPU{Worker: 2 * idx}
				stats[2*idx+1] = WorkerCPU{Worker: 2*idx + 1}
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
			baseBuf := make([]byte, chunk-16)
			fillBase(baseBuf, seedFor(cfg.Seed, int64(idx))^0x5bd1e995)
			targetLen := int64(targetBytes)
			tunnelID := uint64(idx + 1)
			var wgDir sync.WaitGroup
			var wHash, rHash [32]byte
			var wHashOK, rHashOK bool
			wgDir.Add(2)

			// Writer thread.
			go func() {
				defer wgDir.Done()
				buf := make([]byte, chunk)
				h := sha256.New()
				off := int64(0)
				for off < targetLen {
					n := int64(chunk)
					if rem := targetLen - off; rem < n {
						n = rem
					}
					if n >= 16 {
						binary.LittleEndian.PutUint64(buf[0:8], tunnelID)
						binary.LittleEndian.PutUint64(buf[8:16], uint64(off))
						copy(buf[16:n], baseBuf[:n-16])
					} else {
						hdr := baseHeader(tunnelID, uint64(off))
						copy(buf[:n], hdr[:n])
					}
					_ = conn.SetWriteDeadline(time.Now().Add(cfg.Timeout))
					if err := writeAll(conn, buf[:n]); err != nil {
						fail(errorKind(err, "write"))
						break
					}
					_, _ = h.Write(buf[:n])
					sent.Add(n)
					stalls.observe(time.Now())
					off += n
				}
				sum := h.Sum(nil)
				copy(wHash[:], sum)
				wHashOK = off == targetLen
				stats[2*idx] = WorkerCPU{Worker: 2 * idx}
			}()

			// Reader/verifier thread.
			go func() {
				defer wgDir.Done()
				buf := make([]byte, chunk)
				h := sha256.New()
				off := int64(0)
				ok := true
				for off < targetLen {
					n := int64(chunk)
					if rem := targetLen - off; rem < n {
						n = rem
					}
					_ = conn.SetReadDeadline(time.Now().Add(cfg.Timeout))
					if _, err := io.ReadFull(conn, buf[:n]); err != nil {
						kind := errorKind(err, "body")
						if err == io.EOF || err == io.ErrUnexpectedEOF {
							kind = "short_body"
						}
						fail(kind)
						ok = false
						break
					}
					recv.Add(n)
					stalls.observe(time.Now())
					// Verify header: tunnel id and offset, then the payload
					// against the per-tunnel base pattern.
					if n < 8 {
						if !bytes.Equal(buf[:n], baseHeader(tunnelID, uint64(off))[:n]) {
							fail("bad_hash")
							ok = false
							break
						}
					} else {
						if binary.LittleEndian.Uint64(buf[0:8]) != tunnelID {
							fail("bad_hash")
							ok = false
							break
						}
						if n >= 16 {
							if binary.LittleEndian.Uint64(buf[8:16]) != uint64(off) {
								fail("bad_hash")
								ok = false
								break
							}
						} else {
							want := baseHeader(tunnelID, uint64(off))
							if !bytes.Equal(buf[8:n], want[8:n]) {
								fail("bad_hash")
								ok = false
								break
							}
						}
						if n > 16 && !bytes.Equal(buf[16:n], baseBuf[:n-16]) {
							fail("bad_hash")
							ok = false
							break
						}
					}
					_, _ = h.Write(buf[:n])
					off += n
				}
				sum := h.Sum(nil)
				copy(rHash[:], sum)
				rHashOK = ok && off == targetLen
				stats[2*idx+1] = WorkerCPU{Worker: 2*idx + 1}
			}()

			wgDir.Wait()
			if !failed.Load() {
				if !wHashOK || !rHashOK || wHash != rHash {
					fail("bad_hash")
				} else {
					success.Add(1)
				}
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

func baseHeader(id, off uint64) []byte {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[0:8], id)
	binary.LittleEndian.PutUint64(b[8:16], off)
	return b[:]
}

func fillBase(dst []byte, seed uint64) {
	x := seed
	for i := 0; i+8 <= len(dst); i += 8 {
		x += 0x9e3779b97f4a7c15
		z := x
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z = z ^ (z >> 31)
		binary.LittleEndian.PutUint64(dst[i:], z)
	}
	for i := (len(dst) / 8) * 8; i < len(dst); i++ {
		dst[i] = byte(seed >> (8 * uint(i%8)))
	}
}
