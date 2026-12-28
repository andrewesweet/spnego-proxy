package load

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync/atomic"
	"time"
)

func runS2(ctx context.Context, cfg *Config, res *Result) error {
	return executeScheduled(ctx, cfg, res, cfg.Workers, s2Worker)
}

func fillPayload(dst []byte, seed uint64) {
	x := seed ^ 0x9e3779b97f4a7c15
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

// LostTunnel is a tunnel that the proxy refused with a 502 and the error
// connection_terminated: it says that it lost its connection to the upstream.
// Both times are Unix nanoseconds.
type LostTunnel struct {
	Start int64 `json:"start_unix_nano"`
	End   int64 `json:"end_unix_nano"`
}

// maxLostTunnels bounds the list. A run with so many counts for nothing anyway.
const maxLostTunnels = 100

// failTunnel counts a failed tunnel. It enters the latencies with the time limit, so
// that no proxy looks faster for it.
func (st *workerStat) failTunnel(kind string, limit time.Duration) {
	st.Errors.add(kind)
	st.Hist.Add(limit)
}

func s2Worker(ctx context.Context, cfg *Config, cs *connSet, id int, ch <-chan slot, started, completed *atomic.Int64, st *workerStat, readyDone func()) {
	wbuf := make([]byte, 0, 256)
	probe := make([]byte, cfg.BodySize)
	echo := make([]byte, cfg.BodySize)
	cr := newConnReader(nil, 64*1024)
	readyDone()

	for task := range ch {
		if ctx.Err() != nil {
			break
		}
		started.Add(1)
		began := time.Now()
		conn, err := dialWithoutACK(ctx, cfg.Target, cfg.Timeout)
		if err != nil {
			st.failTunnel(errorKind(err, "connect"), cfg.Timeout)
			completed.Add(1)
			continue
		}
		cs.add(conn)
		cr.reset(conn)
		setDeadline(conn, cfg.Timeout)

		req := buildConnectRequest(wbuf, cfg.ConnectHost)
		if err := writeAll(conn, req); err != nil {
			st.failTunnel(errorKind(err, "write"), cfg.Timeout)
			cs.remove(conn)
			_ = conn.Close()
			completed.Add(1)
			continue
		}
		meta, kind, _ := readHeaderOnly(cr)
		if kind != "" {
			st.failTunnel(kind, cfg.Timeout)
			if meta.Status == 502 && meta.Terminated && len(st.Lost) < maxLostTunnels {
				st.Lost = append(st.Lost, LostTunnel{began.UnixNano(), time.Now().UnixNano()})
			}
			cs.remove(conn)
			_ = conn.Close()
			completed.Add(1)
			continue
		}

		fillPayload(probe, seedFor(cfg.Seed, task.seq)^uint64(id+1))
		if err := writeAll(conn, probe); err != nil {
			st.failTunnel(errorKind(err, "write"), cfg.Timeout)
			cs.remove(conn)
			_ = conn.Close()
			completed.Add(1)
			continue
		}

		got := 0
		var first time.Time
		var readErr error
		var readKind string
		for got < len(echo) {
			if cr.r == cr.w {
				if err := cr.fill(); err != nil {
					readErr = err
					readKind = errorKind(err, "body")
					break
				}
			}
			n := copy(echo[got:], cr.buf[cr.r:cr.w])
			cr.r += n
			got += n
			if first.IsZero() && n > 0 {
				first = time.Now()
			}
		}
		cs.remove(conn)
		_ = conn.Close()
		if readErr != nil {
			st.failTunnel(readKind, cfg.Timeout)
			completed.Add(1)
			continue
		}
		if got != len(echo) {
			st.failTunnel("short_body", cfg.Timeout)
			completed.Add(1)
			continue
		}
		if !bytes.Equal(echo, probe) {
			st.failTunnel("bad_hash", cfg.Timeout)
			completed.Add(1)
			continue
		}
		lat := first.Sub(task.at)
		if lat < 0 {
			lat = 0
		}
		st.Success++
		st.Hist.Add(lat)
		cfg.stalls.observe(time.Now())
		if lat > 100*time.Millisecond {
			st.Stalls++
		}
		completed.Add(1)
	}
}
