package proxy

import (
	"io"
	"testing"
	"time"
)

func TestCutEndsTheWriteOfHeldBytes(t *testing.T) {
	const timeout, held = time.Second, 16 << 20
	for _, tc := range []struct {
		name  string
		reads bool
		after func(n int) bool // the write after which the tunnel is cut
	}{
		{"client takes nothing", false, func(n int) bool { return n == 0 }},
		{"client takes data", true, func(n int) bool { return n > 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, conn := tcpPair(t)
			server, peer := tcpPair(t)
			_ = client.SetDeadline(time.Time{})
			tun := newTunnel(conn, peer, nil, nil, timeout)
			c := newSocketCopier(tun.halves[1].dst, tun.halves[1].src, tun.clock)
			defer tun.clock.startWatch().Stop()
			defer server.Close() //nolint:errcheck // test cleanup
			var cutAt time.Time
			waited, write := false, c.writeOnce
			c.writeOnce = func(fd uintptr) bool {
				done := write(fd)
				if done && cutAt.IsZero() && (waited || !tc.reads) && tc.after(c.n) {
					cutAt = time.Now()
					tun.cut("write_timeout")
					if tc.reads {
						go func() { _, _ = io.Copy(io.Discard, client) }()
					}
				}
				if c.n == 0 && !waited && tc.reads {
					waited = true
					go func() { _, _ = io.CopyN(io.Discard, client, held/4) }()
				}
				return done
			}
			c.held = make([]byte, held)
			err := c.flush()
			if cutAt.IsZero() {
				t.Fatal("the tunnel was not cut")
			}
			if took := time.Since(cutAt); !isTimeoutError(err) || took > timeout/2 {
				t.Errorf("the write ended %v after the cut with %v and %d bytes left", took, err, len(c.held))
			}
		})
	}
}
