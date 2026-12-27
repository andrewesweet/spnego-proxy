package proxy

import (
	"io"
	"net"
	"syscall"
	"testing"
)

// openPipeEnds counts the ends of p that are still open pipes.
func openPipeEnds(p splicePipe) (open int) {
	for _, fd := range []int{p.r, p.w} {
		var stat syscall.Stat_t
		if err := syscall.Fstat(fd, &stat); err == nil && stat.Mode&syscall.S_IFMT == syscall.S_IFIFO {
			open++
		}
	}
	return open
}

// TestSplicerClosesDirtyPipe checks that a pipe with bytes in it is closed at
// once after a failure, and neither reused nor left to the garbage collector.
func TestSplicerClosesDirtyPipe(t *testing.T) {
	client, conn, _, upstream := newTunnelTestConnections(t, "tcp")
	if _, err := io.WriteString(client, "bytes"); err != nil {
		t.Fatal(err)
	}
	raw := func(c net.Conn) syscall.RawConn {
		r, err := c.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	s := newSplicer(raw(upstream), raw(conn))
	if n, err := s.take(1 << 20); n != len("bytes") || err != nil {
		t.Fatalf("took %d bytes, %v", n, err)
	}
	_ = upstream.Close()
	if _, err := s.give(); err == nil {
		t.Fatal("no error from a closed connection")
	}
	pipe := s.pipe
	s.discard()
	if open := openPipeEnds(pipe); open != 0 {
		t.Errorf("%d ends of the pipe are still open", open)
	}
	if s.held != 0 {
		t.Errorf("still holds %d bytes", s.held)
	}
}

// TestSparePipesAreFew checks that pipes beyond the spare ones are closed, so
// that ended transfers give their file descriptors back.
func TestSparePipesAreFew(t *testing.T) {
	var pipes []splicePipe
	for range 3 * cap(sparePipes) {
		p, err := getSplicePipe()
		if err != nil {
			t.Fatal(err)
		}
		pipes = append(pipes, p)
	}
	for _, p := range pipes {
		putSplicePipe(p)
	}
	open := 0
	for _, p := range pipes {
		open += openPipeEnds(p)
	}
	if open != 2*cap(sparePipes) {
		t.Errorf("%d pipe ends are open, want %d", open, 2*cap(sparePipes))
	}
}
