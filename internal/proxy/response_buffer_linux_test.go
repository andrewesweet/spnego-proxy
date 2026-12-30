package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestChunkGoesOutWithItsLength(t *testing.T) {
	const chunks, size = 20, 20000
	for name, wrap := range map[string]func(net.Conn) net.Conn{
		"with the bound for slow clients": func(conn net.Conn) net.Conn { return conn },
		"with direct system calls too":    newDirectConn,
	} {
		t.Run(name, func(t *testing.T) {
			client, near := tcpPair(t)
			server, far := tcpPair(t)
			defer near.Close() //nolint:errcheck // the test has read all of it
			defer far.Close()  //nolint:errcheck // the test has read all of it
			source := newResponseConn(far, 0)
			req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
			_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
			resp, err := newHeadReader(source).readResponse(req) //nolint:bodyclose // it reads from the test's own connection
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- relayResponse(wrap(near), resp, source) }()
			chunk := fmt.Sprintf("%x\r\n%s\r\n", size, strings.Repeat("a", size))
			var got []byte
			for n := range chunks {
				_, _ = io.WriteString(server, chunk)
				for strings.Count(string(got), "a\r\n") <= n {
					part := make([]byte, 64<<10)
					k, err := client.Read(part)
					if err != nil {
						t.Fatal(err)
					}
					got = append(got, part[:k]...)
				}
			}
			_, _ = io.WriteString(server, "0\r\n\r\n")
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			// The end of a chunk goes out before the wait for the next one.
			if sent, most := dataSegments(t, near), uint32(2*chunks+2); sent > most {
				t.Errorf("%d segments for %d chunks, want at most %d", sent, chunks, most)
			}
		})
	}
}

func dataSegments(t *testing.T, conn *net.TCPConn) (n uint32) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			t.Error(err)
			return
		}
		n = info.Data_segs_out
	}); err != nil {
		t.Fatal(err)
	}
	return n
}
