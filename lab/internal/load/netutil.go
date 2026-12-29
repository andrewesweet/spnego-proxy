package load

import (
	"bytes"
	"encoding/base64"
	"errors"
	"hash"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bulk"
	"github.com/andrewesweet/spnego-proxy/lab/internal/changing"
)

var errHeaderTooLarge = errors.New("response header too large")

// connSet tracks live sockets so a drain timeout can force them closed.
type connSet struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func newConnSet() *connSet {
	return &connSet{conns: make(map[net.Conn]struct{})}
}

func (s *connSet) add(c net.Conn) {
	if c == nil {
		return
	}
	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
}

func (s *connSet) remove(c net.Conn) {
	if c == nil {
		return
	}
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *connSet) closeAll() {
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.conns = make(map[net.Conn]struct{})
	s.mu.Unlock()
}

// connReader is a small allocation-free buffered reader over a raw socket.
type connReader struct {
	conn net.Conn
	buf  []byte
	r, w int
}

func newConnReader(conn net.Conn, size int) *connReader {
	if size < 4096 {
		size = 4096
	}
	return &connReader{conn: conn, buf: make([]byte, size)}
}

func (cr *connReader) reset(conn net.Conn) {
	cr.conn = conn
	cr.r, cr.w = 0, 0
}

func (cr *connReader) fill() error {
	if cr.r > 0 {
		if cr.r < cr.w {
			copy(cr.buf, cr.buf[cr.r:cr.w])
			cr.w -= cr.r
		} else {
			cr.w = 0
		}
		cr.r = 0
	}
	if cr.w >= len(cr.buf) {
		return errHeaderTooLarge
	}
	n, err := cr.conn.Read(cr.buf[cr.w:])
	if n > 0 {
		cr.w += n
		return nil
	}
	if err == nil {
		return io.ErrNoProgress
	}
	return err
}

func (cr *connReader) readHeaderBlock() ([]byte, error) {
	for {
		if idx := bytes.Index(cr.buf[cr.r:cr.w], []byte("\r\n\r\n")); idx >= 0 {
			hdr := cr.buf[cr.r : cr.r+idx]
			cr.r += idx + 4
			return hdr, nil
		}
		if cr.r == 0 && cr.w == len(cr.buf) {
			return nil, errHeaderTooLarge
		}
		if err := cr.fill(); err != nil {
			return nil, err
		}
	}
}

func (cr *connReader) readLine() ([]byte, error) {
	for {
		if idx := bytes.Index(cr.buf[cr.r:cr.w], []byte("\r\n")); idx >= 0 {
			line := cr.buf[cr.r : cr.r+idx]
			cr.r += idx + 2
			return line, nil
		}
		if cr.r == 0 && cr.w == len(cr.buf) {
			return nil, errHeaderTooLarge
		}
		if err := cr.fill(); err != nil {
			return nil, err
		}
	}
}

func (cr *connReader) hashN(n int64, h hash.Hash) error {
	for n > 0 {
		if cr.r == cr.w {
			if err := cr.fill(); err != nil {
				if err == io.EOF {
					return io.ErrUnexpectedEOF
				}
				return err
			}
		}
		avail := int64(cr.w - cr.r)
		if avail > n {
			avail = n
		}
		_, _ = h.Write(cr.buf[cr.r : cr.r+int(avail)])
		cr.r += int(avail)
		n -= avail
	}
	return nil
}

// compareN reads a body of n bytes and compares it with the one of the seed. A
// wrong body is read to its end too.
func (cr *connReader) compareN(n int64, seed uint64) (good bool, err error) {
	stream := bulk.NewStream(seed, bulk.Chunk)
	good = true
	for off := int64(0); off < n; {
		if cr.r == cr.w {
			if err := cr.fill(); err != nil {
				if err == io.EOF {
					err = io.ErrUnexpectedEOF
				}
				return false, err
			}
		}
		m := int(min(int64(cr.w-cr.r), n-off))
		good = good && stream.Matches(cr.buf[cr.r:cr.r+m], off)
		cr.r += m
		off += int64(m)
	}
	return good, nil
}

func (cr *connReader) readExact(dst []byte) error {
	off := 0
	for off < len(dst) {
		if cr.r == cr.w {
			if err := cr.fill(); err != nil {
				if err == io.EOF {
					return io.ErrUnexpectedEOF
				}
				return err
			}
		}
		n := copy(dst[off:], cr.buf[cr.r:cr.w])
		cr.r += n
		off += n
	}
	return nil
}

func (cr *connReader) readChunked(h hash.Hash) error {
	for {
		line, err := cr.readLine()
		if err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		size := line
		if i := bytes.IndexByte(size, ';'); i >= 0 {
			size = size[:i]
		}
		size = bytes.TrimSpace(size)
		n, err := strconv.ParseInt(string(size), 16, 64)
		if err != nil || n < 0 {
			return errors.New("bad chunk size")
		}
		if n == 0 {
			for {
				trailer, err := cr.readLine()
				if err != nil {
					if err == io.EOF {
						return io.ErrUnexpectedEOF
					}
					return err
				}
				if len(trailer) == 0 {
					return nil
				}
			}
		}
		if err := cr.hashN(n, h); err != nil {
			return err
		}
		crlf, err := cr.readLine()
		if err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if len(crlf) != 0 {
			return errors.New("missing CRLF after chunk")
		}
	}
}

type responseMeta struct {
	Status        int
	ContentLength int64
	HasLength     bool
	Chunked       bool
	ConnClose     bool
	Hash          [32]byte
	HasHash       bool
	BlockCheck    []byte // of a prepared body, valid until the next read
	Terminated    bool   // Proxy-Status has error=connection_terminated
}

func parseResponseHeader(hdr []byte) (responseMeta, error) {
	meta := responseMeta{ContentLength: -1}
	lineEnd := bytes.Index(hdr, []byte("\r\n"))
	var statusLine []byte
	if lineEnd < 0 {
		statusLine = hdr
		hdr = nil
	} else {
		statusLine = hdr[:lineEnd]
		hdr = hdr[lineEnd+2:]
	}
	if !bytes.HasPrefix(statusLine, []byte("HTTP/")) {
		return meta, errors.New("not an HTTP response")
	}
	sp := bytes.IndexByte(statusLine, ' ')
	if sp < 0 {
		return meta, errors.New("malformed status line")
	}
	code := bytes.TrimLeft(statusLine[sp:], " ")
	if len(code) < 3 {
		return meta, errors.New("missing status code")
	}
	st := 0
	for i := 0; i < 3; i++ {
		c := code[i]
		if c < '0' || c > '9' {
			return meta, errors.New("bad status code")
		}
		st = st*10 + int(c-'0')
	}
	meta.Status = st

	for len(hdr) > 0 {
		idx := bytes.Index(hdr, []byte("\r\n"))
		var line []byte
		if idx < 0 {
			line = hdr
			hdr = nil
		} else {
			line = hdr[:idx]
			hdr = hdr[idx+2:]
		}
		if len(line) == 0 {
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := bytes.TrimSpace(line[:colon])
		val := bytes.TrimSpace(line[colon+1:])
		switch {
		case asciiEqualFold(name, "content-length"):
			if n, ok := parseUintDecimal(val); ok {
				meta.ContentLength = int64(n)
				meta.HasLength = true
			}
		case asciiEqualFold(name, "transfer-encoding"):
			if asciiContainsFold(val, "chunked") {
				meta.Chunked = true
			}
		case asciiEqualFold(name, "connection"):
			if asciiContainsFold(val, "close") {
				meta.ConnClose = true
			}
		case asciiEqualFold(name, "x-body-sha256"):
			if b, ok := decodeHashValue(val); ok {
				meta.Hash = b
				meta.HasHash = true
			}
		case asciiEqualFold(name, "proxy-status"):
			for part := range bytes.SplitSeq(val, []byte(";")) {
				meta.Terminated = meta.Terminated || string(bytes.TrimSpace(part)) == "error=connection_terminated"
			}
		case asciiEqualFold(name, "x-block-check"):
			meta.BlockCheck = val
		}
	}
	return meta, nil
}

func asciiEqualFold(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

func asciiContainsFold(b []byte, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	if len(b) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(b); i++ {
		ok := true
		for j := 0; j < len(needle); j++ {
			c := b[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func parseUintDecimal(b []byte) (uint64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	var n uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + uint64(c-'0')
	}
	return n, true
}

func decodeHashValue(val []byte) ([32]byte, bool) {
	var out [32]byte
	if len(val) == 64 {
		for i := 0; i < 32; i++ {
			hi, ok1 := hexNibble(val[2*i])
			lo, ok2 := hexNibble(val[2*i+1])
			if !ok1 || !ok2 {
				return out, false
			}
			out[i] = hi<<4 | lo
		}
		return out, true
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(string(val)); err == nil && len(b) == 32 {
			copy(out[:], b)
			return out, true
		}
	}
	return out, false
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// clientHeaders are what an ordinary client adds, and match what oha sends.
// Copying headers is much of the proxy's work, so a bare Host flatters it.
const defaultHeaders = "Accept: */*\r\nAccept-Encoding: gzip, compress, deflate, br\r\nUser-Agent: loadgen/1.0.0\r\n"

var clientHeaders = defaultHeaders

// S1Request builds the GET used by the load generator through a proxy.
// The self-test sends several on the same connection before it measures.
func S1Request(host string, bodySize int, seed uint64) []byte {
	return buildS1Request(nil, host, bodySize, seed, "")
}

func buildS1Request(dst []byte, host string, bodySize int, seed uint64, token string) []byte {
	return buildGET(dst, "/bytes/", host, bodySize, seed, token)
}

// s1Request is buildS1Request with the changing field, if the run has one.
func (c *Config) s1Request(dst []byte, seed uint64, token string) []byte {
	dst = buildS1Request(dst, c.Host, c.BodySize, seed, token)
	if c.Changing == nil {
		return dst
	}
	dst = append(dst[:len(dst)-len("\r\n")], changing.Name+": "...)
	dst = changing.Append(dst, seed, *c.Changing)
	return append(dst, "\r\n\r\n"...)
}

func buildGET(dst []byte, path, host string, bodySize int, seed uint64, token string) []byte {
	dst = dst[:0]
	dst = append(dst, "GET http://"...)
	dst = append(dst, host...)
	dst = append(dst, path...)
	dst = strconv.AppendInt(dst, int64(bodySize), 10)
	dst = append(dst, "?seed="...)
	dst = strconv.AppendUint(dst, seed, 10)
	dst = append(dst, " HTTP/1.1\r\nHost: "...)
	dst = append(dst, host...)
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

func buildConnectRequest(dst []byte, connectHost string) []byte {
	dst = dst[:0]
	dst = append(dst, "CONNECT "...)
	dst = append(dst, connectHost...)
	dst = append(dst, " HTTP/1.1\r\nHost: "...)
	dst = append(dst, connectHost...)
	dst = append(dst, "\r\n\r\n"...)
	return dst
}

// readFullResponse consumes one response, verifying status, length and hash.
// It returns "" on success or the error class name. sumBuf is reused so the
// hot S1 loop does not allocate a 32-byte hash slice per request.
func readFullResponse(cr *connReader, h hash.Hash, sumBuf []byte, mustHash bool) (string, []byte, error) {
	hdr, err := cr.readHeaderBlock()
	if err != nil {
		return errorKind(err, "header"), sumBuf, err
	}
	meta, perr := parseResponseHeader(hdr)
	if perr != nil {
		return "status", sumBuf, perr
	}
	if meta.Status != 200 {
		return "status", sumBuf, nil
	}
	h.Reset()
	if meta.Chunked {
		if err := cr.readChunked(h); err != nil {
			return errorKind(err, "body"), sumBuf, err
		}
	} else if meta.HasLength {
		if err := cr.hashN(meta.ContentLength, h); err != nil {
			return errorKind(err, "body"), sumBuf, err
		}
	} else {
		return "short_body", sumBuf, errors.New("response has no length")
	}
	sumBuf = h.Sum(sumBuf[:0])
	if mustHash {
		if !meta.HasHash {
			return "bad_hash", sumBuf, errors.New("response hash header missing")
		}
		if len(sumBuf) != 32 || !bytes.Equal(sumBuf, meta.Hash[:]) {
			return "bad_hash", sumBuf, errors.New("body hash mismatch")
		}
	}
	return "", sumBuf, nil
}

// readHeaderOnly reads and parses one response header block without a body
// (used for CONNECT setup).
func readHeaderOnly(cr *connReader) (responseMeta, string, error) {
	hdr, err := cr.readHeaderBlock()
	if err != nil {
		return responseMeta{}, errorKind(err, "header"), err
	}
	meta, perr := parseResponseHeader(hdr)
	if perr != nil {
		return responseMeta{}, "status", perr
	}
	if meta.Status < 200 || meta.Status > 299 {
		return meta, "status", nil
	}
	return meta, "", nil
}

func setDeadline(c net.Conn, timeout time.Duration) {
	if timeout > 0 {
		_ = c.SetDeadline(time.Now().Add(timeout))
	}
}

func writeAll(c net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := c.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
