package load

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"time"
)

func runS3(ctx context.Context, cfg *Config, res *Result) error {
	return executeScheduled(ctx, cfg, res, cfg.Conns, s3Worker)
}

func buildUploadRequest(dst []byte, host string, n int, token string) []byte {
	dst = dst[:0]
	dst = append(dst, "POST http://"...)
	dst = append(dst, host...)
	dst = append(dst, "/hash HTTP/1.1\r\nHost: "...)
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

// readExpectedResponse reads one response and verifies every body byte
// against Content-Length and X-Body-SHA256.
func readExpectedResponse(cr *connReader, h hash.Hash, sumBuf []byte, expect int64, mustHash bool) (string, []byte) {
	hdr, err := cr.readHeaderBlock()
	if err != nil {
		return errorKind(err, "header"), sumBuf
	}
	meta, perr := parseResponseHeader(hdr)
	if perr != nil {
		return "status", sumBuf
	}
	if meta.Status != 200 {
		return "status", sumBuf
	}
	if meta.Chunked || !meta.HasLength || meta.ContentLength != expect {
		return "short_body", sumBuf
	}
	h.Reset()
	if err := cr.hashN(meta.ContentLength, h); err != nil {
		return errorKind(err, "body"), sumBuf
	}
	sumBuf = h.Sum(sumBuf[:0])
	if mustHash {
		if !meta.HasHash {
			return "bad_hash", sumBuf
		}
		if len(sumBuf) != 32 || !bytes.Equal(sumBuf, meta.Hash[:]) {
			return "bad_hash", sumBuf
		}
	}
	return "", sumBuf
}

func s3Worker(ctx context.Context, cfg *Config, cs *connSet, id int, ch <-chan slot, started, completed *atomic.Int64, st *workerStat, readyDone func()) {
	var conn net.Conn
	bufSize := 64 * 1024
	if bufSize < cfg.BodySize+8192 && cfg.BodySize < 4<<20 {
		bufSize = cfg.BodySize + 8192
	}
	var cr *connReader
	var h hash.Hash = sha256.New()
	sumBuf := make([]byte, 0, 32)
	wbuf := make([]byte, 0, 512)
	var payload []byte
	if cfg.Upload {
		payload = make([]byte, cfg.BodySize)
	}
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

	do := func(seq int64, count bool) string {
		setDeadline(conn, cfg.Timeout)
		useToken := ""
		if cfg.DirectToken && firstOnConn {
			useToken = token
		}
		if !cfg.Upload {
			req := buildS1Request(wbuf, cfg.Host, cfg.BodySize, seedFor(cfg.Seed, seq), useToken)
			if err := writeAll(conn, req); err != nil {
				return errorKind(err, "write")
			}
			firstOnConn = false
			kind, sb := readExpectedResponse(cr, h, sumBuf, int64(cfg.BodySize), true)
			sumBuf = sb
			if kind != "" {
				return kind
			}
			if count {
				st.BytesReceived += int64(cfg.BodySize)
			}
			return ""
		}
		fillBase(payload, seedFor(cfg.Seed, seq)^0x5bd1e995)
		digest := sha256.Sum256(payload)
		req := buildUploadRequest(wbuf, cfg.Host, cfg.BodySize, useToken)
		if err := writeAll(conn, req); err != nil {
			return errorKind(err, "write")
		}
		if err := writeAll(conn, payload); err != nil {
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
		var want [64]byte
		hex.Encode(want[:], digest[:])
		if !bytes.Equal(got[:], want[:]) {
			return "bad_hash"
		}
		if count {
			st.BytesSent += int64(cfg.BodySize)
		}
		return ""
	}

	for w := 0; w < cfg.WarmupRequests; w++ {
		if !ensureConn() {
			st.WarmupErrors++
			break
		}
		if kind := do(-1-int64(id*1000+w), false); kind != "" {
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
