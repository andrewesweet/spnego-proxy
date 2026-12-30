package proxy

import (
	"io"
	"net"
	"os"
	"syscall"
	"testing"
)

func openPipeEnds(p splicePipe) (open int) {
	for _, fd := range []int{p.r, p.w} {
		var stat syscall.Stat_t
		if err := syscall.Fstat(fd, &stat); err == nil && stat.Mode&syscall.S_IFMT == syscall.S_IFIFO {
			open++
		}
	}
	return open
}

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
	pipe := s.pipe.splicePipe
	s.pipe.discard()
	if open := openPipeEnds(pipe); open != 0 {
		t.Errorf("%d ends of the pipe are still open", open)
	}
	if s.pipe.left != 0 {
		t.Errorf("still holds %d bytes", s.pipe.left)
	}
}

func closeSparePipes() {
	for {
		select {
		case p := <-sparePipes:
			p.close()
		default:
			return
		}
	}
}

func fullPipe(t *testing.T) filledPipe {
	t.Helper()
	closeSparePipes()
	p, err := getSplicePipe()
	if err != nil {
		t.Fatal(err)
	}
	held, err := syscall.Write(p.w, make([]byte, splicePipeSize))
	if err != nil {
		t.Fatal(err)
	}
	return filledPipe{p, held}
}

func TestPipeWithBytesIsNoSparePipe(t *testing.T) {
	t.Run("splicer", func(t *testing.T) {
		out, in, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close() //nolint:errcheck // nobody reads it
		defer in.Close()  //nolint:errcheck // nobody reads it
		raw, err := in.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		// Room for two pages, of which the first byte takes one.
		if err := raw.Control(func(fd uintptr) {
			_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, fd, fSetPipeSize, uintptr(2*os.Getpagesize()))
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := in.WriteString("x"); err != nil {
			t.Fatal(err)
		}
		s := newSplicer(raw, raw)
		s.pipe = fullPipe(t)
		defer s.pipe.discard()
		if n, err := s.give(); n == 0 || err != nil {
			t.Fatalf("gave %d bytes, %v", n, err)
		}
		if s.pipe.left == 0 || len(sparePipes) > 0 {
			t.Errorf("%d bytes left, %d spare pipes", s.pipe.left, len(sparePipes))
		}
	})
	t.Run("loop", func(t *testing.T) {
		h := &loopHalf{transfer: new(transfer)}
		h.pipe = fullPipe(t)
		pipe := h.pipe.splicePipe
		h.drop()
		if open := openPipeEnds(pipe); open > 0 || len(sparePipes) > 0 {
			t.Errorf("%d ends of the pipe are open, %d spare pipes", open, len(sparePipes))
		}
	})
}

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
