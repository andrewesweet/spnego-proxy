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
		conn, err := dialTCP(ctx, cfg.Target, cfg.Timeout)
		if err != nil {
			st.Errors.add(errorKind(err, "connect"))
			completed.Add(1)
			continue
		}
		cs.add(conn)
		cr.reset(conn)
		setDeadline(conn, cfg.Timeout)

		req := buildConnectRequest(wbuf, cfg.ConnectHost)
		if err := writeAll(conn, req); err != nil {
			st.Errors.add(errorKind(err, "write"))
			cs.remove(conn)
			_ = conn.Close()
			completed.Add(1)
			continue
		}
		_, kind, _ := readHeaderOnly(cr)
		if kind != "" {
			st.Errors.add(kind)
			cs.remove(conn)
			_ = conn.Close()
			completed.Add(1)
			continue
		}

		fillPayload(probe, seedFor(cfg.Seed, task.seq)^uint64(id+1))
		if err := writeAll(conn, probe); err != nil {
			st.Errors.add(errorKind(err, "write"))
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
			st.Errors.add(readKind)
			completed.Add(1)
			continue
		}
		if got != len(echo) {
			st.Errors.add("short_body")
			completed.Add(1)
			continue
		}
		if !bytes.Equal(echo, probe) {
			st.Errors.add("bad_hash")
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
