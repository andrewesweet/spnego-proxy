package trace

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// diagSample puts TCP_INFO in an inet_diag_msg whose header was sampled
// earlier, while the socket was established and both queues had data.
func diagSample(t *testing.T, tcp []byte) sock {
	t.Helper()
	ne := binary.NativeEndian
	m := make([]byte, 72+4+len(tcp))
	m[0], m[1] = syscall.AF_INET, 1
	ne.PutUint32(m[56:], 13)
	ne.PutUint32(m[60:], 21)
	ne.PutUint32(m[68:], 1234)
	ne.PutUint16(m[72:], uint16(4+len(tcp)))
	ne.PutUint16(m[74:], info)
	copy(m[76:], tcp)
	s, err := decodeDiag(m)
	if err != nil {
		t.Fatal(err)
	}
	if !s.found || !s.owned || s.gone() {
		t.Fatalf("lost socket ownership: %+v", s)
	}
	return s
}

func TestDiagDisconnect(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = ln.SetDeadline(deadline)
	c, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Until(deadline))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(deadline)
	peer, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(deadline)
	const payload = 3723
	if _, err := c.Write(make([]byte, payload)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(peer, make([]byte, payload)); err != nil {
		t.Fatal(err)
	}

	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	sample := func() []byte {
		t.Helper()
		var buf [232]byte
		size := uint32(len(buf))
		var errno syscall.Errno
		err := raw.Control(func(fd uintptr) {
			_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_INFO,
				uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&size)), 0)
		})
		if err != nil || errno != 0 || size < 216 {
			t.Fatalf("TCP_INFO: %v, %v, %d bytes", err, errno, size)
		}
		return buf[:size]
	}
	if s := diagSample(t, sample()); !s.counters || s.written != payload {
		t.Fatalf("live socket: %+v", s)
	}

	// AF_UNSPEC runs tcp_disconnect without releasing the descriptor.
	addr := syscall.RawSockaddr{Family: syscall.AF_UNSPEC}
	var errno syscall.Errno
	err = raw.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_CONNECT, fd, uintptr(unsafe.Pointer(&addr)), unsafe.Sizeof(addr))
	})
	if err != nil || errno != 0 {
		t.Fatalf("connect(AF_UNSPEC): %v, %v", err, errno)
	}
	tcp := sample()
	t.Logf("after disconnect: state %d, notsent_bytes %d", tcp[0], binary.NativeEndian.Uint32(tcp[144:]))
	if s := diagSample(t, tcp); tcp[0] != 7 || s.state != 7 || s.counters || s.written != 0 || s.received != 0 || s.rx != 0 || s.tx != 0 {
		t.Fatalf("disconnected socket: %+v", s)
	}
	// The other endpoint received a reset. It did not disconnect locally,
	// so the lab can still measure what reached it for TUNNEL-15.
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("want reset, got %v", err)
	}
	if got, ok := (&link{raw: peer}).arrived(); !ok || got != payload {
		t.Fatalf("peer received %d, ok %t", got, ok)
	}
}

func TestDiagDisconnectDuringInfo(t *testing.T) {
	// A live socket can have queued its first write without transmitting
	// any payload. The handshake segments still count.
	ne := binary.NativeEndian
	tcp := make([]byte, 216)
	tcp[0] = 1
	ne.PutUint32(tcp[136:], 1)
	ne.PutUint32(tcp[140:], 1)
	ne.PutUint32(tcp[144:], 74242)
	if s := diagSample(t, tcp); !s.counters || s.written != 74242 || s.rx != 13 || s.tx != 21 {
		t.Fatalf("live first write: %+v", s)
	}
	// Linux can sample even tcpi_state before it locks the socket for
	// the counters. A disconnect in between clears both segment counts.
	clear(tcp[136:144])
	if s := diagSample(t, tcp); s.counters || s.written != 0 || s.rx != 0 || s.tx != 0 {
		t.Fatalf("disconnect during tcp_get_info: %+v", s)
	}
	// CLOSE alone rules out using the counters, even if some remain.
	tcp[0] = 7
	ne.PutUint64(tcp[128:], 872)
	ne.PutUint64(tcp[200:], 3723)
	if s := diagSample(t, tcp); s.counters || s.received != 0 || s.written != 0 || s.tx != 0 || s.rx != 0 {
		t.Fatalf("closed socket: %+v", s)
	}
}
