package proxy

import (
	"io"
	"net"
	"syscall"
	"testing"
)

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
	fd := s.pipe.r
	s.discard()
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err == nil && stat.Mode&syscall.S_IFMT == syscall.S_IFIFO {
		t.Error("the pipe is still open")
	}
	if s.pipe != nil || s.held != 0 {
		t.Errorf("still holds %d bytes", s.held)
	}
}
