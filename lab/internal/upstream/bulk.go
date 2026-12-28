package upstream

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bulk"
)

// This file serves S3 and S4. The receiver of every byte compares it with the
// one that was sent, see package bulk.

const (
	maxBulk   = 512 << 20 // the longest body
	bulkPiece = 64 << 10  // the most that one splice takes
)

// serveBlock answers GET /block/N?seed=S with N bytes of the stream of S. Like
// serveBytes it writes the whole response with one call, and the header has the
// same length.
func (s *Server) serveBlock(c net.Conn, w *bulk.Writer, length, query []byte) bool {
	n, ok := parseLength(length)
	seed, err := strconv.ParseUint(string(bytes.TrimPrefix(query, []byte("seed="))), 10, 64)
	if !ok || n < bulk.TagSize || n > maxBulk || err != nil {
		_ = writeSimple(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return false
	}
	proof := bulk.Proof(seed, n)
	hdr := make([]byte, 0, responseHeaderSpace)
	hdr = append(hdr, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: "...)
	hdr = strconv.AppendInt(hdr, n, 10)
	hdr = append(hdr, "\r\nX-Block-Check: "...)
	hdr = append(hdr, proof[:]...)
	hdr = append(hdr, "\r\n\r\n"...)
	stream := bulk.NewStream(seed, bulk.Chunk)
	s.sending.Add(1)
	defer s.sending.Add(-1)
	if w.Write(c, hdr, &stream, 0, int(n)) != nil {
		return false
	}
	s.bytesOut.Add(n)
	return true
}

// settle waits for the writes of this file that go on. A client can have all its
// bytes before the write that sent them returns and is counted. A write that
// does not end soon stays uncounted, as its bytes did not get through.
func (s *Server) settle() {
	for end := time.Now().Add(100 * time.Millisecond); s.sending.Load() > 0 && time.Now().Before(end); {
		time.Sleep(100 * time.Microsecond)
	}
}

// junk reports whether something else than a request follows a bulk body. A
// proxy that sends the end of a body twice causes that.
func junk(br *bufio.Reader) bool {
	next, _ := br.Peek(1)
	return len(next) > 0 && !bytes.Contains([]byte("GPC"), next)
}

// takeBulk reads the body of a POST to /bulk. Its first bytes name the stream
// that the rest has to follow. The answer is as long as a SHA-256 sum. A
// wrong body is counted as a violation, and its answer is no proof.
func (s *Server) takeBulk(c net.Conn, br *bufio.Reader, bufp *[]byte, n int64) bool {
	if n < bulk.TagSize || n > maxBulk {
		return false
	}
	tag, err := br.Peek(bulk.TagSize)
	if err != nil {
		return false
	}
	if *bufp == nil {
		*bufp = make([]byte, bulk.ReadSize)
	}
	buf := *bufp
	seed := bulk.Seed(tag)
	stream := bulk.NewStream(seed, bulk.Chunk)
	good := true
	for off := int64(0); off < n; {
		// What br holds comes first. After that c is read without the detour.
		p, err := br.Peek(int(min(int64(br.Buffered()), n-off)))
		if len(p) == 0 {
			var m int
			m, err = c.Read(buf[:min(int64(len(buf)), n-off)])
			p = buf[:m]
		}
		good = good && stream.Matches(p, off)
		off += int64(len(p))
		s.bytesIn.Add(int64(len(p)))
		_, _ = br.Discard(min(len(p), br.Buffered()))
		if err != nil && off < n {
			return false
		}
	}
	proof := bulk.Proof(seed, n)
	if !good {
		s.vBody.Add(1)
		copy(proof[:], strings.Repeat("0", len(proof)))
	}
	s.sending.Add(1)
	defer s.sending.Add(-1)
	if !writeSimple(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 64\r\n\r\n"+string(proof[:])) {
		return false
	}
	s.bytesOut.Add(int64(len(proof)))
	return true
}

// spliceEcho sends everything back without copying it into this process. The
// generator compares what returns with what it sent. That covers both ways
// through the proxy, so there is nothing to check here.
func (s *Server) spliceEcho(c net.Conn, br *bufio.Reader) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return
	}
	early, _ := br.Peek(br.Buffered())
	n, err := writeCount(c, early)
	s.bytesIn.Add(int64(len(early)))
	s.bytesOut.Add(int64(n))
	if err != nil {
		return
	}
	var pipe [2]int
	if err := syscall.Pipe2(pipe[:], syscall.O_CLOEXEC|syscall.O_NONBLOCK); err != nil {
		return
	}
	defer syscall.Close(pipe[0])
	defer syscall.Close(pipe[1])
	for {
		n, err := splice(raw.Read, func(fd int) (int64, error) {
			return syscall.Splice(fd, nil, pipe[1], nil, bulkPiece, spliceFlags)
		})
		if err != nil {
			return
		}
		s.bytesIn.Add(n)
		for n > 0 {
			s.sending.Add(1)
			m, err := splice(raw.Write, func(fd int) (int64, error) {
				return syscall.Splice(pipe[0], nil, fd, nil, int(n), spliceFlags)
			})
			s.bytesOut.Add(m) // nothing if it failed
			s.sending.Add(-1)
			if err != nil {
				return
			}
			n -= m
		}
	}
}

const spliceFlags = 1 | 2 // SPLICE_F_MOVE and SPLICE_F_NONBLOCK

// splice repeats one call until the socket is ready. No bytes mean the end.
func splice(when func(func(uintptr) bool) error, call func(fd int) (int64, error)) (n int64, err error) {
	waited := when(func(fd uintptr) bool {
		for {
			if n, err = call(int(fd)); err != syscall.EINTR {
				return err != syscall.EAGAIN
			}
		}
	})
	if waited != nil {
		return 0, waited
	}
	if err == nil && n == 0 {
		err = io.EOF
	}
	return n, err
}
