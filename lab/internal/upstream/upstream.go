// Package upstream is the fake upstream proxy used under load. It parses HTTP
// on raw TCP sockets, keeps per-socket authentication state, and serves
// deterministic-on-seed bodies and CONNECT tunnels from memory.
package upstream

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bulk"
)

const (
	ViolMissingToken    = "missing_token"
	ViolReusedToken     = "reused_token"
	ViolLateToken       = "late_token"
	ViolConnectOnUsed   = "connect_on_used_socket"
	ViolWrongBody       = "wrong_body"
	maxTokenSample      = 64
	responseHeaderSpace = 512
	streamChunk         = 256 * 1024
	blockThreshold      = 25 * time.Millisecond
)

// Server is the fake upstream proxy.
type Server struct {
	Addr string

	ln        net.Listener
	closed    chan struct{}
	closeOnce sync.Once
	closing   bool
	connMu    sync.Mutex
	active    map[net.Conn]struct{}
	wg        sync.WaitGroup

	secret uint64
	seq    atomic.Uint64
	tokens *tokenSet
	sample []string
	sampMu sync.Mutex

	conns    atomic.Int64
	requests atomic.Int64
	connects atomic.Int64
	bytesIn  atomic.Int64
	bytesOut atomic.Int64

	blockedWrites atomic.Int64
	blockedBodies atomic.Int64

	vMissing atomic.Int64
	vReused  atomic.Int64
	vLate    atomic.Int64
	vConnect atomic.Int64
	vBody    atomic.Int64
}

// Stats is a snapshot of server counters.
type Stats struct {
	Conns          int64
	Requests       int64
	Connects       int64
	BytesIn        int64
	BytesOut       int64
	BlockedWrites  int64
	BlockedBodies  int64
	DistinctTokens int64
	Violations     map[string]int64
	TokenSample    []string
}

const tokenShards = 64

type tokenSet struct {
	shards [tokenShards]struct {
		mu sync.Mutex
		m  map[[32]byte]struct{}
	}
	count atomic.Int64
}

func newTokenSet() *tokenSet {
	t := &tokenSet{}
	for i := range t.shards {
		t.shards[i].m = make(map[[32]byte]struct{})
	}
	return t
}

// add records a token hash and reports whether it is new.
func (t *tokenSet) add(token []byte) bool {
	sum := sha256.Sum256(token)
	sh := &t.shards[sum[0]&(tokenShards-1)]
	sh.mu.Lock()
	_, seen := sh.m[sum]
	if !seen {
		sh.m[sum] = struct{}{}
	}
	sh.mu.Unlock()
	if !seen {
		t.count.Add(1)
	}
	return !seen
}

// Start listens on addr (127.0.0.1:0 for a free port) and serves the fake
// upstream proxy.
func Start(addr string) (*Server, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{
		Addr:   ln.Addr().String(),
		ln:     ln,
		closed: make(chan struct{}),
		active: make(map[net.Conn]struct{}),
		secret: randomUint64(),
		tokens: newTokenSet(),
	}
	go s.acceptLoop()
	return s, nil
}

func randomUint64() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		v := binary.LittleEndian.Uint64(b[:])
		if v != 0 {
			return v
		}
	}
	return uint64(time.Now().UnixNano()) | 1
}

// Close stops accepting and closes all active connections.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.ln.Close()
		s.connMu.Lock()
		s.closing = true
		for c := range s.active {
			_ = c.Close()
		}
		s.connMu.Unlock()
		s.wg.Wait()
	})
	return nil
}

// Stats returns current counters.
func (s *Server) Stats() Stats {
	st := Stats{
		Conns:          s.conns.Load(),
		Requests:       s.requests.Load(),
		Connects:       s.connects.Load(),
		BytesIn:        s.bytesIn.Load(),
		BytesOut:       s.bytesOut.Load(),
		BlockedWrites:  s.blockedWrites.Load(),
		BlockedBodies:  s.blockedBodies.Load(),
		DistinctTokens: s.tokens.count.Load(),
		Violations:     make(map[string]int64),
	}
	if n := s.vMissing.Load(); n != 0 {
		st.Violations[ViolMissingToken] = n
	}
	if n := s.vReused.Load(); n != 0 {
		st.Violations[ViolReusedToken] = n
	}
	if n := s.vLate.Load(); n != 0 {
		st.Violations[ViolLateToken] = n
	}
	if n := s.vConnect.Load(); n != 0 {
		st.Violations[ViolConnectOnUsed] = n
	}
	if n := s.vBody.Load(); n != 0 {
		st.Violations[ViolWrongBody] = n
	}
	s.sampMu.Lock()
	st.TokenSample = append([]string(nil), s.sample...)
	s.sampMu.Unlock()
	return st
}

func (s *Server) acceptLoop() {
	var backoff time.Duration
	for {
		c, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				if backoff == 0 {
					backoff = 5 * time.Millisecond
				} else {
					backoff *= 2
					if backoff > 100*time.Millisecond {
						backoff = 100 * time.Millisecond
					}
				}
				time.Sleep(backoff)
				continue
			}
			return
		}
		backoff = 0
		s.conns.Add(1)
		s.connMu.Lock()
		if s.closing {
			s.connMu.Unlock()
			_ = c.Close()
			continue
		}
		s.active[c] = struct{}{}
		s.connMu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				s.connMu.Lock()
				delete(s.active, c)
				s.connMu.Unlock()
				_ = c.Close()
			}()
			s.handle(c)
		}()
	}
}

var (
	hdrProxyAuth  = []byte("Proxy-Authorization")
	hdrLength     = []byte("Content-Length")
	hdrConnection = []byte("Connection")
	schemeNeg     = []byte("Negotiate ")
	closeWord     = []byte("close")
)

func trimCRLF(b []byte) []byte {
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
		if n = len(b); n > 0 && b[n-1] == '\r' {
			b = b[:n-1]
		}
	}
	return b
}

func readLine(br *bufio.Reader) ([]byte, error) {
	line, err := br.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		for err == bufio.ErrBufferFull {
			_, err = br.ReadSlice('\n')
		}
		return nil, errors.New("line too long")
	}
	if err != nil {
		return nil, err
	}
	return trimCRLF(line), nil
}

func containsFoldASCII(b, word []byte) bool {
	if len(word) == 0 {
		return true
	}
	for i := 0; i+len(word) <= len(b); i++ {
		ok := true
		for j := 0; j < len(word); j++ {
			c := b[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != word[j] {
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

func parseLength(b []byte) (int64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	var n int64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
		if n < 0 || n > 1<<40 {
			return 0, false
		}
	}
	return n, true
}

func (s *Server) handle(c net.Conn) {
	br := bufio.NewReaderSize(c, 64*1024)
	buf := make([]byte, 0, 4096)
	ioBuf := make([]byte, 32*1024)
	hasher := sha256.New()
	var blocks bulk.Writer
	var bulkBuf []byte

	used := false
	for {
		line, err := readLine(br)
		if err != nil {
			return
		}
		if len(line) == 0 {
			continue
		}
		sp1 := bytes.IndexByte(line, ' ')
		if sp1 <= 0 {
			return
		}
		method := line[:sp1]
		rest := bytes.TrimLeft(line[sp1+1:], " ")
		sp2 := bytes.IndexByte(rest, ' ')
		var target []byte
		if sp2 < 0 {
			target = rest
		} else {
			target = rest[:sp2]
		}
		if len(target) == 0 {
			return
		}
		s.requests.Add(1)

		var token []byte
		hasToken := false
		var contentLength int64
		hasCL := false
		closeAfter := false
		for {
			hline, err := readLine(br)
			if err != nil {
				return
			}
			if len(hline) == 0 {
				break
			}
			colon := bytes.IndexByte(hline, ':')
			if colon <= 0 {
				continue
			}
			name := bytes.TrimSpace(hline[:colon])
			val := bytes.TrimSpace(hline[colon+1:])
			switch {
			case bytes.EqualFold(name, hdrProxyAuth):
				if len(val) > len(schemeNeg) && bytes.EqualFold(val[:len(schemeNeg)], schemeNeg) {
					tok := bytes.TrimSpace(val[len(schemeNeg):])
					if len(tok) > 0 {
						token = tok
						hasToken = true
					}
				}
			case bytes.EqualFold(name, hdrLength):
				if n, ok := parseLength(val); ok {
					contentLength = n
					hasCL = true
				}
			case bytes.EqualFold(name, hdrConnection):
				if containsFoldASCII(val, closeWord) {
					closeAfter = true
				}
			}
		}

		isFirst := !used
		used = true
		isConnect := bytes.Equal(method, []byte("CONNECT"))
		if isConnect {
			s.connects.Add(1)
		}

		if isFirst {
			if !hasToken {
				s.vMissing.Add(1)
				_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				return
			}
			if !s.tokens.add(token) {
				s.vReused.Add(1)
			} else {
				s.sampMu.Lock()
				if len(s.sample) == maxTokenSample { // keep the newest
					s.sample = append(s.sample[:0], s.sample[1:]...)
				}
				s.sample = append(s.sample, string(token))
				s.sampMu.Unlock()
			}
		} else if hasToken {
			s.vLate.Add(1)
		}
		if isConnect && !isFirst {
			s.vConnect.Add(1)
		}

		if isConnect {
			host := connectHost(target)
			if _, err := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
				return
			}
			switch host {
			case "bulk":
				s.spliceEcho(c, br)
			case "sink":
				s.tunnelSink(br, ioBuf)
			case "source":
				s.tunnelSource(c, ioBuf)
			default:
				s.tunnelEcho(c, br, ioBuf)
			}
			return
		}

		path, query := splitPath(target)
		if bytes.HasPrefix(path, []byte("/stream/")) {
			n, ok := parseLength(path[len("/stream/"):])
			if !ok || n > 512<<20 {
				if !writeSimple(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") {
					return
				}
				return
			}
			state, ok := seedState(query)
			if !ok {
				state = s.secret ^ (s.seq.Add(1) * 0x9E3779B97F4A7C15)
			}
			if !s.serveStream(c, n, state, closeAfter) {
				return
			}
			if closeAfter {
				return
			}
			continue
		}
		if bytes.HasPrefix(path, []byte("/bytes/")) {
			n, ok := parseLength(path[len("/bytes/"):])
			if !ok || n > 512<<20 {
				if !writeSimple(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") {
					return
				}
				return
			}
			state, ok := seedState(query)
			if !ok {
				state = s.secret ^ (s.seq.Add(1) * 0x9E3779B97F4A7C15)
			}
			if !s.serveBytes(c, &buf, int(n), state, closeAfter) {
				return
			}
			if closeAfter {
				return
			}
			continue
		}
		if bytes.Equal(path, []byte("/hash")) && bytes.Equal(method, []byte("POST")) {
			sum, ok := s.readBodyHash(br, ioBuf, hasher, contentLength, hasCL)
			if !ok {
				return
			}
			var hexbuf [64]byte
			hex.Encode(hexbuf[:], sum[:])
			prefix := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 64\r\n\r\n"
			if closeAfter {
				prefix = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 64\r\nConnection: close\r\n\r\n"
			}
			if len(buf) < len(prefix)+64 {
				buf = make([]byte, len(prefix)+64)
			}
			msg := append(buf[:0], prefix...)
			msg = append(msg, hexbuf[:]...)
			if !writeAll(c, msg) {
				return
			}
			s.bytesOut.Add(64)
			if closeAfter {
				return
			}
			continue
		}
		if n, ok := bytes.CutPrefix(path, []byte("/block/")); ok {
			if !s.serveBlock(c, &blocks, n, query) || closeAfter {
				return
			}
			continue
		}
		if bytes.Equal(path, []byte("/bulk")) && bytes.Equal(method, []byte("POST")) {
			if !hasCL || !s.takeBulk(c, br, &bulkBuf, contentLength) || closeAfter {
				return
			}
			continue
		}
		if hasCL && contentLength > 0 {
			if !discardBody(br, ioBuf, contentLength) {
				return
			}
		}
		if !writeSimple(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n") {
			return
		}
		if closeAfter {
			return
		}
	}
}

func connectHost(target []byte) string {
	t := string(target)
	if i := strings.LastIndexByte(t, ':'); i > 0 && !strings.HasSuffix(t, "]") {
		t = t[:i]
	}
	t = strings.Trim(t, "[]")
	return strings.ToLower(t)
}

func splitPath(target []byte) (path, query []byte) {
	if i := bytes.IndexByte(target, '?'); i >= 0 {
		query = target[i+1:]
		target = target[:i]
	}
	if i := bytes.Index(target, []byte("://")); i >= 0 {
		rest := target[i+3:]
		if j := bytes.IndexByte(rest, '/'); j >= 0 {
			path = rest[j:]
		} else {
			path = []byte("/")
		}
	} else {
		path = target
	}
	return path, query
}

func seedState(query []byte) (uint64, bool) {
	for len(query) > 0 {
		var part []byte
		if i := bytes.IndexByte(query, '&'); i >= 0 {
			part = query[:i]
			query = query[i+1:]
		} else {
			part = query
			query = nil
		}
		if bytes.HasPrefix(part, []byte("seed=")) && len(part) > 5 {
			h := uint64(14695981039346656037)
			for _, b := range part[5:] {
				h ^= uint64(b)
				h *= 1099511628211
			}
			return h ^ 0x9E3779B97F4A7C15, true
		}
	}
	return 0, false
}

func fillBody(buf []byte, state uint64) {
	i := 0
	for ; i+8 <= len(buf); i += 8 {
		state += 0x9E3779B97F4A7C15
		z := state
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		z ^= z >> 31
		binary.LittleEndian.PutUint64(buf[i:], z)
	}
	if i < len(buf) {
		state += 0x9E3779B97F4A7C15
		z := state
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		z ^= z >> 31
		var tail [8]byte
		binary.LittleEndian.PutUint64(tail[:], z)
		copy(buf[i:], tail[:len(buf)-i])
	}
}

func (s *Server) serveBytes(c net.Conn, bufp *[]byte, n int, state uint64, closeAfter bool) bool {
	need := responseHeaderSpace + n
	buf := *bufp
	if cap(buf) < need {
		buf = make([]byte, need)
	} else {
		buf = buf[:need]
	}
	body := buf[responseHeaderSpace : responseHeaderSpace+n]
	fillBody(body, state)
	sum := sha256.Sum256(body)
	hdr := buf[:0]
	hdr = append(hdr, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: "...)
	hdr = strconv.AppendInt(hdr, int64(n), 10)
	hdr = append(hdr, "\r\nX-Body-SHA256: "...)
	hdr = hex.AppendEncode(hdr, sum[:])
	hdr = append(hdr, "\r\n"...)
	if closeAfter {
		hdr = append(hdr, "Connection: close\r\n"...)
	}
	hdr = append(hdr, "\r\n"...)
	if len(hdr) > responseHeaderSpace {
		return false
	}
	start := responseHeaderSpace - len(hdr)
	copy(buf[start:responseHeaderSpace], hdr)
	if !writeAll(c, buf[start:responseHeaderSpace+n]) {
		*bufp = buf
		return false
	}
	*bufp = buf
	s.bytesOut.Add(int64(n))
	return true
}

// fillStreamRange fills dst with the deterministic stream pattern for
// absolute offsets off..off+len(dst). It splits by absolute 8-byte block so a
// slow reader can verify any slice of a body generated in pieces.
func fillStreamRange(dst []byte, seed uint64, off int64) {
	for i := 0; i < len(dst); {
		pos := off + int64(i)
		block := uint64(pos / 8)
		x := seed + (block+1)*0x9E3779B97F4A7C15
		z := x
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		z ^= z >> 31
		var word [8]byte
		binary.LittleEndian.PutUint64(word[:], z)
		n := copy(dst[i:], word[int(pos%8):])
		i += n
	}
}

func (s *Server) serveStream(c net.Conn, n int64, state uint64, closeAfter bool) bool {
	hdr := make([]byte, 0, responseHeaderSpace)
	hdr = append(hdr, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: "...)
	hdr = strconv.AppendInt(hdr, n, 10)
	hdr = append(hdr, "\r\n"...)
	if closeAfter {
		hdr = append(hdr, "Connection: close\r\n"...)
	}
	hdr = append(hdr, "\r\n"...)
	if !writeAll(c, hdr) {
		return false
	}
	buf := make([]byte, streamChunk)
	var marked atomic.Bool
	var off int64
	for off < n {
		m := int64(len(buf))
		if n-off < m {
			m = n - off
		}
		fillStreamRange(buf[:m], state, off)
		w, err := s.writeMonitored(c, buf[:m], &marked)
		if w > 0 {
			s.bytesOut.Add(int64(w))
			off += int64(w)
		}
		if err != nil {
			return false
		}
	}
	return true
}

// writeMonitored counts a write as blocked once it has been in flight for
// blockThreshold, and keeps counting while it stays blocked. A body response
// whose write is still blocked at a snapshot therefore ticks during the run.
func (s *Server) writeMonitored(c net.Conn, b []byte, body *atomic.Bool) (int, error) {
	done := make(chan struct{})
	go func() {
		timer := time.NewTimer(blockThreshold)
		defer timer.Stop()
		select {
		case <-timer.C:
			s.blockedWrites.Add(1)
			if body.CompareAndSwap(false, true) {
				s.blockedBodies.Add(1)
			}
			ticker := time.NewTicker(blockThreshold)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					s.blockedWrites.Add(1)
				case <-done:
					return
				}
			}
		case <-done:
		}
	}()
	n, err := writeCount(c, b)
	close(done)
	return n, err
}

func (s *Server) readBodyHash(br *bufio.Reader, ioBuf []byte, hasher hashWriter, length int64, hasCL bool) (*[32]byte, bool) {
	if !hasCL {
		length = 0
	}
	hasher.Reset()
	remaining := length
	for remaining > 0 {
		want := int64(len(ioBuf))
		if remaining < want {
			want = remaining
		}
		n, err := br.Read(ioBuf[:want])
		if n > 0 {
			_, _ = hasher.Write(ioBuf[:n])
			s.bytesIn.Add(int64(n))
			remaining -= int64(n)
		}
		if err != nil {
			if remaining == 0 {
				break
			}
			if err == io.EOF && remaining > 0 {
				return nil, false
			}
			var zero *[32]byte
			return zero, false
		}
	}
	var digest [32]byte
	hasher.Sum(digest[:0])
	return &digest, true
}

type hashWriter interface {
	io.Writer
	Reset()
	Sum([]byte) []byte
}

func discardBody(br *bufio.Reader, ioBuf []byte, length int64) bool {
	remaining := length
	for remaining > 0 {
		want := int64(len(ioBuf))
		if remaining < want {
			want = remaining
		}
		n, err := br.Read(ioBuf[:want])
		if n > 0 {
			remaining -= int64(n)
		}
		if err != nil {
			return false
		}
	}
	return true
}

func (s *Server) tunnelEcho(c net.Conn, br *bufio.Reader, buf []byte) {
	for {
		n, err := br.Read(buf)
		if n > 0 {
			s.bytesIn.Add(int64(n))
			written, werr := writeCount(c, buf[:n])
			s.bytesOut.Add(int64(written))
			if werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) tunnelSink(br *bufio.Reader, buf []byte) {
	for {
		n, err := br.Read(buf)
		if n > 0 {
			s.bytesIn.Add(int64(n))
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) tunnelSource(c net.Conn, buf []byte) {
	state := s.secret ^ (s.seq.Add(1) * 0x9E3779B97F4A7C15)
	fillBody(buf, state)
	for {
		n, err := c.Write(buf)
		if n > 0 {
			s.bytesOut.Add(int64(n))
		}
		if err != nil {
			return
		}
	}
}

func writeSimple(c net.Conn, msg string) bool {
	return writeAll(c, []byte(msg))
}

func writeAll(c net.Conn, b []byte) bool {
	_, err := writeCount(c, b)
	return err == nil
}

func writeCount(c net.Conn, b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n, err := c.Write(b)
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		b = b[n:]
	}
	return total, nil
}
