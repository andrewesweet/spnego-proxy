package upstream

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bulk"
)

const (
	maxBulk   = 512 << 20
	bulkPiece = 64 << 10
)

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

func (s *Server) settle() {
	for end := time.Now().Add(100 * time.Millisecond); s.sending.Load() > 0 && time.Now().Before(end); {
		time.Sleep(100 * time.Microsecond)
	}
}

func junk(br *bufio.Reader) bool {
	next, _ := br.Peek(1)
	return len(next) > 0 && !bytes.Contains([]byte("GPC"), next)
}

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
			s.bytesOut.Add(m)
			s.sending.Add(-1)
			if err != nil {
				return
			}
			n -= m
		}
	}
}

const spliceFlags = 1 | 2 // SPLICE_F_MOVE and SPLICE_F_NONBLOCK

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

// tunnelFlow sends until the client ends its own flow, which for flow-down is empty.
func (s *Server) tunnelFlow(c net.Conn, br *bufio.Reader, host string) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	var stop atomic.Bool
	var wg sync.WaitGroup
	defer wg.Wait()
	if host != "flow-up" {
		wg.Go(func() {
			_ = bulk.SendFlow(c, bulk.FlowSeed(s.secret^(s.seq.Add(1)*0x9E3779B97F4A7C15)), &stop, &s.bytesOut)
		})
	}
	early, _ := br.Peek(br.Buffered())
	if err := bulk.ReceiveFlow(tc, early, &s.bytesIn); err != nil {
		if errors.Is(err, bulk.ErrFlow) {
			s.vBody.Add(1)
		}
		_ = c.Close()
		return
	}
	stop.Store(true)
	if host == "flow-up" {
		_ = bulk.EndFlow(c, 0)
	}
}
