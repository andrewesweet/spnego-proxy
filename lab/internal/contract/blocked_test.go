package contract

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// TestBlockedCutWithWindowProbe scripts what the kernel says while a proxy
// cuts a blocked tunnel. The numbers are from a run of the Go port. At 3.3 s
// TCP probed the closed window, 26,624 bytes moved into the taker's queue, and
// their acknowledgement took 40 ms.
func TestBlockedCutWithWindowProbe(t *testing.T) {
	const T = 3 * time.Second
	type event struct {
		at        time.Duration
		rx, acked int64 // the taker's queue, and what the proxy's TCP knows of it
		written   int64 // by the proxy
	}
	full := event{80 * time.Millisecond, 100352, 100352, 4087808}
	probe := []event{{3302 * time.Millisecond, 126976, 100352, 4087808}, {3342 * time.Millisecond, 126976, 126976, 4087808}}
	early := []event{{1702 * time.Millisecond, 126976, 100352, 4087808}, {1742 * time.Millisecond, 126976, 126976, 4087808}}
	progress := event{time.Second, 126976, 126976, 4114432}
	later := []event{{3302 * time.Millisecond, 153600, 126976, 4114432}, {3342 * time.Millisecond, 153600, 153600, 4114432}}
	for _, c := range []struct {
		name   string
		cut    time.Duration
		events []event
		want   string // "" for a right cut
	}{
		{"on time, no probe", T, []event{full}, ""},
		{"on time, probe after the cut", T, append([]event{full}, probe...), ""},
		{"early, no probe", T / 2, []event{full}, "cut early"},
		{"early, probe after the cut", T / 2, append([]event{full}, early...), "cut early"},
		{"early after progress", 2500 * time.Millisecond, append([]event{full, progress}, later...), "cut early"},
		{"on time after progress", 4 * time.Second, append([]event{full, progress}, later...), ""},
		{"late, whatever a probe moves", 4500 * time.Millisecond, append([]event{full}, probe...), "still passed bytes on"},
	} {
		for _, accepted := range []bool{false, true} {
			t.Run(c.name, func(t *testing.T) {
				zero := time.Now()
				b := &blockedTunnel{name: "silent", taker: &tunnelEnd{accepted: accepted}, passed: -1, moved: zero, still: zero, sampled: zero}
				var now event
				for at := time.Duration(0); at < 6*time.Second; at += 20 * time.Millisecond {
					for _, e := range c.events {
						if e.at <= at {
							now = e
						}
					}
					own := &tcpRow{state: tcpEstablished, rx: now.rx, got: now.rx}
					peer := &tcpRow{state: tcpEstablished, tx: now.written - now.acked, acked: now.acked}
					if accepted {
						peer.acked++ // for the SYN
					}
					b.sample(zero.Add(at), zero.Add(at+time.Millisecond), own, peer)
					if at%trickleEvery == 0 {
						b.trickle = append(b.trickle, trickled{zero.Add(at), zero.Add(at)})
					}
				}
				if b.passed != now.written {
					t.Errorf("%d bytes were passed on, want %d", b.passed, now.written)
				}
				var came []byte
				for i := range int(c.cut / trickleEvery) {
					came = append(came, trickleText(i)...)
				}
				b.reply = ptStartStream(bytes.NewReader(came))
				<-b.reply.done
				err := b.judgeCut(T)
				if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
					t.Errorf("verdict %v, want %q", err, c.want)
				}
			})
		}
	}
}

// TestPassedCountsOnce compares the kernel's counts with what was written, on
// both kinds of connection and at every moment of a window that opens again.
func TestPassedCountsOnce(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialled, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer dialled.Close()
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	for _, end := range []*tunnelEnd{{conn: dialled}, {conn: accepted, accepted: true}} {
		proxy := dialled
		if end.conn == dialled {
			proxy = accepted
		}
		end.br = bufio.NewReader(end.conn)
		var written, read int64
		for {
			_ = proxy.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			n, err := proxy.Write(make([]byte, 64<<10))
			written += int64(n)
			if err != nil {
				break
			}
		}
		b := &blockedTunnel{taker: end, passed: -1, quiet: true,
			here: end.conn.LocalAddr().(*net.TCPAddr).Port, there: end.conn.RemoteAddr().(*net.TCPAddr).Port}
		t.Logf("accepted=%t: the kernel took %d bytes", end.accepted, written)
		for range 300 {
			if written-read < 8<<10 {
				break // the buffers of this kernel hold less
			}
			if err := b.look(); err != nil {
				t.Fatal(err)
			}
			if b.passed != written-read {
				t.Fatalf("accepted=%t: %d bytes passed on, want %d-%d", end.accepted, b.passed, written, read)
			}
			n, err := io.CopyN(io.Discard, end.conn, 8<<10)
			read += n
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Millisecond)
		}
	}
}

// TestQueuedForTheProxy has a flood that nobody reads. All of it is in the
// kernel then, whatever its buffers can hold, and nothing in the proxy.
func TestQueuedForTheProxy(t *testing.T) {
	for _, size := range []int{0, 32 << 10, 2 << 20} {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		dialled, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer dialled.Close()
		accepted, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer accepted.Close()
		for _, giver := range []*tunnelEnd{{conn: dialled}, {conn: accepted, accepted: true}} {
			proxy := accepted
			if giver.conn == accepted {
				proxy = dialled
			}
			if size > 0 {
				_ = proxy.(*net.TCPConn).SetReadBuffer(size)
			}
			var given int64
			for err == nil {
				_ = giver.conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
				var n int
				n, err = giver.conn.Write(make([]byte, 64<<10))
				given += int64(n)
			}
			err = nil
			const taken = 10_000
			if _, err := io.CopyN(io.Discard, proxy, taken); err != nil {
				t.Fatal(err)
			}
			if queued, err := queuedFor(giver); err != nil || queued != given-taken {
				t.Errorf("buffer %d, accepted=%t: %d bytes in the kernel, want %d, %v", size, giver.accepted, queued, given-taken, err)
			}
		}
	}
}
