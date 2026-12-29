package load

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/upstream"
)

// fault changes a stream of bytes from offset at on. It gets one block of
// length size, and what it returns is sent in its place.
type fault struct {
	name string
	size int
	edit func(block []byte) []byte
}

var bulkFaults = []fault{
	{"one bit changed", 1, func(b []byte) []byte { b[0] ^= 1; return b }},
	{"one byte lost", 1, func([]byte) []byte { return nil }},
	{"a chunk lost", 64 << 10, func([]byte) []byte { return nil }},
	{"one byte twice", 1, func(b []byte) []byte { return append(b, b...) }},
	{"a chunk twice", 64 << 10, func(b []byte) []byte { return append(b, b...) }},
	{"two bytes swapped", 2, func(b []byte) []byte { b[0], b[1] = b[1], b[0]; return b }},
	{"two chunks swapped", 128 << 10, func(b []byte) []byte { return append(b[64<<10:len(b):len(b)], b[:64<<10]...) }},
	{"two pieces without tags swapped", 16 << 10, func(b []byte) []byte { return append(b[8<<10:len(b):len(b)], b[:8<<10]...) }},
	{"a piece replaced by the one before", 16 << 10, func(b []byte) []byte { copy(b[8<<10:], b[:8<<10]); return b }},
	{"zeros", 4 << 10, func(b []byte) []byte { clear(b); return b }},
}

// startBulkRelay is a proxy that adds a token to the first request of each
// connection and plants f in what the first connection carries one way, at
// bytes behind the first header.
func startBulkRelay(t *testing.T, to string, f *fault, up bool, at int64) string {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var conns atomic.Int64
	relay := func(client net.Conn) {
		defer client.Close()
		server, err := net.Dial("tcp4", to)
		if err != nil {
			return
		}
		defer server.Close()
		n := conns.Add(1)
		in, out := bufio.NewReader(client), bufio.NewReader(server)
		token := base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "%s-%d", t.Name(), n))
		if passHeader(server, in, "Proxy-Authorization: Negotiate "+token+"\r\n") != nil {
			return
		}
		go func() {
			defer server.Close()
			pass(server, in, f, up && n == 1, at)
		}()
		if passHeader(client, out, "") == nil {
			pass(client, out, f, !up && n == 1, at)
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go relay(c)
		}
	}()
	return ln.Addr().String()
}

func passHeader(w io.Writer, r *bufio.Reader, extra string) error {
	var head strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" {
			_, err := io.WriteString(w, head.String()+extra+line)
			return err
		}
		head.WriteString(line)
	}
}

func pass(w io.Writer, r io.Reader, f *fault, here bool, at int64) {
	if here && f != nil {
		if _, err := io.CopyN(w, r, at); err != nil {
			return
		}
		block := make([]byte, f.size)
		if _, err := io.ReadFull(r, block); err != nil {
			return
		}
		if _, err := w.Write(f.edit(block)); err != nil {
			return
		}
	}
	_, _ = io.Copy(w, r)
}

// TestBulkFaults sends S3 and S4 through a relay to the real upstream. Without
// a fault everything has to arrive. One fault in one of the streams has to fail.
func TestBulkFaults(t *testing.T) {
	const size = 512 << 10
	for _, dir := range []struct {
		name string
		mode Mode
		up   bool
	}{{"S3 download", ModeS3, false}, {"S3 upload", ModeS3, true}, {"S4 up", ModeS4, true}, {"S4 down", ModeS4, false}} {
		run := func(t *testing.T, f *fault, at int64) (*Result, upstream.Stats) {
			t.Parallel()
			srv, err := upstream.Start("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			cfg := baseConfig(dir.mode, startBulkRelay(t, srv.Addr, f, dir.up, at))
			cfg.Timeout = 700 * time.Millisecond
			cfg.Drain = 2 * time.Second
			cfg.Upload, cfg.Conns, cfg.BodySize, cfg.Duration, cfg.Rate = dir.up, 2, size, 100*time.Millisecond, 40
			cfg.Tunnels, cfg.Bytes, cfg.WriteChunks = 2, 2*size, 4
			res, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			return res, srv.Stats()
		}
		t.Run(dir.name, func(t *testing.T) {
			res, st := run(t, nil, 0)
			moved := res.Success * size
			sent, got := moved, int64(0)
			if dir.mode == ModeS4 {
				got = moved
			} else if !dir.up {
				sent, got = 0, moved
			}
			if res.Success < 2 || res.Errors.Total() != 0 || res.Unfinished != 0 || res.BytesSent != sent || res.BytesReceived != got || len(st.Violations) != 0 {
				t.Errorf("success=%d unfinished=%d sent=%d received=%d errors=%+v violations=%v", res.Success, res.Unfinished, res.BytesSent, res.BytesReceived, res.Errors, st.Violations)
			}
		})
		for _, f := range bulkFaults {
			// In the first tag, over the end of a chunk, inside one, at a whole
			// chunk, and at the very end of what the connection carries.
			for _, at := range []int64{3, 64<<10 - 1, 100_000, 128 << 10, size - int64(f.size)} {
				t.Run(fmt.Sprintf("%s/%s at %d", dir.name, f.name, at), func(t *testing.T) {
					res, st := run(t, &f, at)
					if res.Errors.Total() == 0 {
						t.Errorf("the generator noticed nothing, success=%d violations=%v", res.Success, st.Violations)
					}
				})
			}
		}
	}
}

// TestBulkMixedUp has a relay that hands each client what belongs to another.
func TestBulkMixedUp(t *testing.T) {
	srv, err := upstream.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		var clients, servers []net.Conn
		for i := range 2 {
			c, err1 := ln.Accept()
			s, err2 := net.Dial("tcp4", srv.Addr)
			if err1 != nil || err2 != nil {
				return
			}
			clients, servers = append(clients, c), append(servers, s)
			_ = passHeader(s, bufio.NewReader(c), fmt.Sprintf("Proxy-Authorization: Negotiate bWl4%d\r\n", i))
		}
		for i := range 2 {
			go func() { _, _ = io.Copy(clients[i], servers[1-i]); _ = clients[i].Close() }()
		}
	}()
	cfg := baseConfig(ModeS3, ln.Addr().String())
	cfg.Conns, cfg.BodySize, cfg.Rate, cfg.Duration, cfg.Timeout = 2, 128<<10, 20, 100*time.Millisecond, time.Second
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Success != 0 || res.Errors.BadHash != 2 {
		t.Errorf("success=%d errors=%+v, want two wrong bodies", res.Success, res.Errors)
	}
}

// TestBulkEnds has faults at the end of a connection, where no later transfer
// would show them.
func TestBulkEnds(t *testing.T) {
	const size = 128 << 10
	twice := &fault{"one byte twice", 1, func(b []byte) []byte { return append(b, b...) }}
	for name, up := range map[string]bool{"download": false, "upload": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, err := upstream.Start("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			cfg := baseConfig(ModeS3, startBulkRelay(t, srv.Addr, twice, up, size-1))
			cfg.Upload, cfg.Conns, cfg.BodySize, cfg.Duration, cfg.Rate = up, 1, size, 100*time.Millisecond, 10
			res, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if res.Success != 1 || res.Errors.Total()+srv.Stats().Violations[upstream.ViolWrongBody] == 0 {
				t.Errorf("success=%d errors=%+v violations=%v", res.Success, res.Errors, srv.Stats().Violations)
			}
		})
	}
	for name, echo := range map[string]func(net.Conn, *bufio.Reader){
		"reset": func(c net.Conn, br *bufio.Reader) {
			_, _ = io.CopyN(c, br, size)
			_ = c.(*net.TCPConn).SetLinger(0)
		},
		"trickle": func(c net.Conn, br *bufio.Reader) {
			for b, err := br.ReadByte(); err == nil; b, err = br.ReadByte() {
				time.Sleep(25 * time.Millisecond)
				if _, err := c.Write([]byte{b}); err != nil {
					return
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
				if passHeader(io.Discard, br, "") == nil {
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
					echo(c, br)
				}
			}()
			cfg := baseConfig(ModeS4, ln.Addr().String())
			cfg.Timeout, cfg.Tunnels, cfg.Bytes = 300*time.Millisecond, 1, size
			res, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if res.Success != 0 || res.Errors.Total() != 1 {
				t.Errorf("success=%d errors=%+v", res.Success, res.Errors)
			}
		})
	}
}
