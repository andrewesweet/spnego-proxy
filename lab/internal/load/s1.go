package load

import (
	"context"
	"crypto/sha256"
	"hash"
	"net"
	"sync/atomic"
	"time"
)

func runS1(ctx context.Context, cfg *Config, res *Result) error {
	return executeScheduled(ctx, cfg, res, cfg.Conns, s1Worker)
}

func s1Worker(ctx context.Context, cfg *Config, cs *connSet, id int, ch <-chan slot, started, completed *atomic.Int64, st *workerStat, readyDone func()) {
	var conn net.Conn
	bufSize := cfg.BodySize + 8192
	if bufSize < 64*1024 {
		bufSize = 64 * 1024
	}
	var cr *connReader
	var h hash.Hash = sha256.New()
	sumBuf := make([]byte, 0, 32)
	wbuf := make([]byte, 0, 512)
	var token string
	firstOnConn := false

	closeConn := func() {
		if conn != nil {
			cs.remove(conn)
			_ = conn.Close()
			conn = nil
		}
	}
	defer closeConn()

	dial := cfg.dialS1
	if dial == nil {
		dial = dialTCP
	}
	ensureConn := func() bool {
		if conn != nil {
			return true
		}
		c, err := dial(ctx, cfg.Target, cfg.Timeout)
		if err != nil {
			return false
		}
		conn = c
		cs.add(conn)
		if cr == nil {
			cr = newConnReader(conn, bufSize)
		} else {
			cr.reset(conn)
		}
		firstOnConn = true
		if cfg.DirectToken {
			token = fakeToken()
		}
		return true
	}

	// Warm-up runs on the same persistent connections before the timed
	// schedule, establishing the proxy's upstream sockets/tokens outside the
	// measured window.
	for w := 0; w < cfg.WarmupRequests; w++ {
		if !ensureConn() {
			st.WarmupErrors++
			break
		}
		setDeadline(conn, cfg.Timeout)
		useToken := ""
		if cfg.DirectToken && firstOnConn {
			useToken = token
		}
		req := buildS1Request(wbuf, cfg.Host, cfg.BodySize, seedFor(cfg.Seed, -1-int64(id*1000+w)), useToken)
		if err := writeAll(conn, req); err != nil {
			st.WarmupErrors++
			closeConn()
			continue
		}
		firstOnConn = false
		kind, sb, _ := readFullResponse(cr, h, sumBuf, true)
		sumBuf = sb
		if kind != "" {
			st.WarmupErrors++
			closeConn()
		}
	}
	readyDone()

	for task := range ch {
		if ctx.Err() != nil {
			break
		}
		started.Add(1)
		if task.at.IsZero() {
			task.at = time.Now()
		}
		if !ensureConn() {
			st.Errors.add("connect")
			completed.Add(1)
			continue
		}
		setDeadline(conn, cfg.Timeout)
		useToken := ""
		if cfg.DirectToken && firstOnConn {
			useToken = token
		}
		req := buildS1Request(wbuf, cfg.Host, cfg.BodySize, seedFor(cfg.Seed, task.seq), useToken)
		if err := writeAll(conn, req); err != nil {
			st.Errors.add(errorKind(err, "write"))
			closeConn()
			completed.Add(1)
			continue
		}
		firstOnConn = false
		kind, sb, _ := readFullResponse(cr, h, sumBuf, true)
		sumBuf = sb
		if kind != "" {
			st.Errors.add(kind)
			closeConn()
			completed.Add(1)
			continue
		}
		lat := time.Since(task.at)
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
