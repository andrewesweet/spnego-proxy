package load

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bulk"
)

func runS3(ctx context.Context, cfg *Config, res *Result) error {
	return executeScheduled(ctx, cfg, res, cfg.Conns, s3Worker)
}

func buildUploadRequest(dst []byte, host string, n int, token string) []byte {
	dst = dst[:0]
	dst = append(dst, "POST http://"...)
	dst = append(dst, host...)
	dst = append(dst, "/bulk HTTP/1.1\r\nHost: "...)
	dst = append(dst, host...)
	dst = append(dst, "\r\nContent-Length: "...)
	dst = strconv.AppendInt(dst, int64(n), 10)
	dst = append(dst, "\r\n"...)
	dst = append(dst, clientHeaders...)
	if token != "" {
		dst = append(dst, "Proxy-Authorization: Negotiate "...)
		dst = append(dst, token...)
		dst = append(dst, "\r\n"...)
	}
	dst = append(dst, "\r\n"...)
	return dst
}

// readBlock reads one response and compares its body with the expected one.
func readBlock(cr *connReader, size int64, seed uint64) string {
	hdr, err := cr.readHeaderBlock()
	if err != nil {
		return errorKind(err, "header")
	}
	meta, err := parseResponseHeader(hdr)
	if err != nil || meta.Status != 200 {
		return "status"
	}
	if meta.Chunked || meta.ContentLength != size {
		return "short_body"
	}
	if proof := bulk.Proof(seed, size); string(meta.BlockCheck) != string(proof[:]) {
		return "bad_hash"
	}
	good, err := cr.compareN(size, seed)
	if err != nil {
		return errorKind(err, "body")
	}
	if !good {
		return "bad_hash"
	}
	return ""
}

func s3Worker(ctx context.Context, cfg *Config, cs *connSet, id int, ch <-chan slot, started, completed *atomic.Int64, st *workerStat, readyDone func()) {
	var conn net.Conn
	var cr *connReader
	var w bulk.Writer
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

	ensureConn := func() bool {
		if conn != nil {
			return true
		}
		c, err := dialTCP(ctx, cfg.Target, cfg.Timeout)
		if err != nil {
			return false
		}
		conn = c
		cs.add(conn)
		if cr == nil {
			cr = newConnReader(conn, bulk.ReadSize)
		} else {
			cr.reset(conn)
		}
		firstOnConn = true
		if cfg.DirectToken {
			token = fakeToken()
		}
		return true
	}

	do := func(seq int64, count bool) string {
		setDeadline(conn, cfg.Timeout)
		useToken := ""
		if cfg.DirectToken && firstOnConn {
			useToken = token
		}
		if !cfg.Upload {
			seed := seedFor(cfg.Seed, seq)
			req := buildGET(wbuf, "/block/", cfg.Host, cfg.BodySize, seed, useToken)
			if err := writeAll(conn, req); err != nil {
				return errorKind(err, "write")
			}
			firstOnConn = false
			if kind := readBlock(cr, int64(cfg.BodySize), seed); kind != "" {
				return kind
			}
			if count {
				st.BytesReceived += int64(cfg.BodySize)
			}
			return ""
		}
		seed := seedFor(cfg.Seed, seq) ^ 0x5bd1e995
		req := buildUploadRequest(wbuf, cfg.Host, cfg.BodySize, useToken)
		if err := writeAll(conn, req); err != nil {
			return errorKind(err, "write")
		}
		stream := bulk.NewStream(seed, bulk.Chunk)
		if err := w.Write(conn, nil, &stream, 0, cfg.BodySize); err != nil {
			return errorKind(err, "write")
		}
		firstOnConn = false
		hdr, err := cr.readHeaderBlock()
		if err != nil {
			return errorKind(err, "header")
		}
		meta, perr := parseResponseHeader(hdr)
		if perr != nil {
			return "status"
		}
		if meta.Status != 200 {
			return "status"
		}
		if meta.Chunked || !meta.HasLength || meta.ContentLength != 64 {
			return "short_body"
		}
		var got [64]byte
		if err := cr.readExactBytes(got[:]); err != nil {
			if ioEOFOrUnexpected(err) {
				return "short_body"
			}
			return errorKind(err, "body")
		}
		if got != bulk.Proof(seed, int64(cfg.BodySize)) {
			return "bad_hash"
		}
		if count {
			st.BytesSent += int64(cfg.BodySize)
		}
		return ""
	}

	for i := 0; i < cfg.WarmupRequests; i++ {
		if !ensureConn() {
			st.WarmupErrors++
			break
		}
		if kind := do(-1-int64(id*1000+i), false); kind != "" {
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
		st.Started++
		if task.at.IsZero() {
			task.at = time.Now()
		}
		if !ensureConn() {
			st.Errors.add("connect")
			st.Completed++
			completed.Add(1)
			continue
		}
		if kind := do(task.seq, true); kind != "" {
			st.Errors.add(kind)
			closeConn()
			st.Completed++
			completed.Add(1)
			continue
		}
		st.Success++
		st.Completed++
		completed.Add(1)
	}
	// No answer is due any more. Bytes that a proxy sends twice come at once.
	if conn != nil {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
		if cr.r < cr.w || cr.fill() == nil {
			st.Errors.add("bad_hash")
		}
	}
}

// readExactBytes consumes n bytes from the buffered socket.
func (cr *connReader) readExactBytes(dst []byte) error {
	for len(dst) > 0 {
		if cr.r == cr.w {
			if err := cr.fill(); err != nil {
				return err
			}
		}
		n := copy(dst, cr.buf[cr.r:cr.w])
		cr.r += n
		dst = dst[n:]
	}
	return nil
}

func ioEOFOrUnexpected(err error) bool {
	return err == io.EOF || err == io.ErrUnexpectedEOF
}
