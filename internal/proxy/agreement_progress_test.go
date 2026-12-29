package proxy

import (
	"bufio"
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

// TUNNEL-16. The octets of the 2xx are no bytes of the tunnel. If they had to wait
// for a client that read nothing, their way out must not set the idle clock back.
func TestALateAgreementIsNoProgress(t *testing.T) {
	const timeout, late = time.Second, 600 * time.Millisecond
	for _, tc := range []struct {
		name string
		loop bool
		data string // of the server, behind the 2xx
		want time.Duration
	}{
		{name: "goroutines", want: timeout},
		{name: "goroutines, with data", data: "hello", want: late + timeout},
		{name: "event loop", loop: true, want: timeout},
		{name: "event loop, with data", loop: true, data: "hello", want: late + timeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.loop && runtime.GOOS != "linux" {
				t.Skip("no event loop")
			}
			t.Parallel()
			client, conn := newTunnelTestTCPPair(t)
			peer, upstream := newTunnelTestTCPPair(t)
			// Fill the way to the client.
			_ = conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			for err := error(nil); err == nil; {
				_, err = conn.Write(make([]byte, 64<<10))
			}
			_ = conn.SetWriteDeadline(time.Time{})
			if _, err := io.WriteString(upstream, tc.data); err != nil {
				t.Fatal(err)
			}
			if !tc.loop {
				conn = struct{ net.Conn }{conn} // no loop takes it
			}
			tunnel := newTunnel(conn, peer, bufio.NewReader(conn), bufio.NewReader(peer), timeout)
			tunnel.halves[1].agreement = []byte("HTTP/1.1 200 OK\r\n\r\n")
			start := time.Now()
			go func() {
				time.Sleep(late)
				_, _ = io.Copy(io.Discard, client)
			}()
			tunnel.run()
			if took := time.Since(start); took < tc.want-50*time.Millisecond || took > tc.want+300*time.Millisecond {
				t.Errorf("the tunnel ended after %v, want %v", took, tc.want)
			}
			if tunnel.reason != "idle_timeout" || tunnel.halves[1].sent != int64(len(tc.data)) {
				t.Errorf("reason %q, %d bytes down", tunnel.reason, tunnel.halves[1].sent)
			}
		})
	}
}
