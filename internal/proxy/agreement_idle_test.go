package proxy

import (
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestLateReadOfTheConnectAnswerIsNoProgress(t *testing.T) {
	const timeout, late = 4 * time.Second, 2500 * time.Millisecond
	for _, tc := range []struct {
		name, data string
		want       time.Duration
	}{
		{"answer only", "", timeout},
		{"answer and data", "hello", late + timeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, conn := net.Pipe()
				peer, upstream := net.Pipe()
				defer client.Close()   //nolint:errcheck // test cleanup
				defer upstream.Close() //nolint:errcheck // test cleanup
				s := &ClientSession{conn: conn, reqReader: newHeadReader(conn), cfg: Config{IdleTimeout: timeout}}
				req := &http.Request{Method: http.MethodConnect, Host: "example.test:443"}
				answer := &http.Response{ProtoMajor: 1, ProtoMinor: 1, StatusCode: http.StatusOK, Header: http.Header{}}
				s.commitTunnel(req, peer, newHeadReader(peer), answer, nil, false)
				start := time.Now()
				go func() {
					time.Sleep(late)
					_, _ = io.Copy(io.Discard, client)
				}()
				go func() { _, _ = io.WriteString(upstream, tc.data) }()
				s.tunnel.run()
				if took := time.Since(start); took != tc.want {
					t.Errorf("the tunnel ended after %v, want %v", took, tc.want)
				}
				if s.tunnel.reason != "idle_timeout" || s.tunnel.halves[1].sent != int64(len(tc.data)) {
					t.Errorf("reason %q, %d bytes down", s.tunnel.reason, s.tunnel.halves[1].sent)
				}
			})
		})
	}
}

func TestIdleTunnelEndsWhileTheClientReadsTheConnectAnswer(t *testing.T) {
	const timeout, step = 4 * time.Second, time.Second
	for name, upload := range map[string]error{"upload open": nil, "upload ended": io.EOF} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, conn := net.Pipe()
				peer, upstream := net.Pipe()
				defer client.Close()   //nolint:errcheck // test cleanup
				defer upstream.Close() //nolint:errcheck // test cleanup
				go func() { _, _ = io.Copy(io.Discard, upstream) }()
				ended := endedUpload{conn, upload}
				s := &ClientSession{conn: ended, reqReader: newHeadReader(ended), cfg: Config{IdleTimeout: timeout}}
				req := &http.Request{Method: http.MethodConnect, Host: "example.test:443"}
				answer := &http.Response{ProtoMajor: 1, ProtoMinor: 1, StatusCode: http.StatusOK, Header: http.Header{"X-Long": {strings.Repeat("a", 100)}}}
				s.commitTunnel(req, peer, newHeadReader(peer), answer, nil, false)
				start := time.Now()
				last := make(chan time.Duration, 1)
				go func() {
					var at time.Duration
					for {
						time.Sleep(step)
						if _, err := client.Read(make([]byte, 1)); err != nil {
							last <- at
							return
						}
						at = time.Since(start)
					}
				}()
				s.tunnel.run()
				if got := <-last; got > timeout {
					t.Errorf("the client still got bytes after %v, with an idle timeout of %v", got, timeout)
				}
				if s.tunnel.reason != "idle_timeout" {
					t.Errorf("reason %q", s.tunnel.reason)
				}
			})
		})
	}
}

type endedUpload struct {
	net.Conn
	err error
}

func (c endedUpload) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(p)
}

func TestSlowClientOfATunnel(t *testing.T) {
	const timeout, data = 10 * time.Second, 20
	const pace = 1030 * time.Millisecond // off the ticks of the abort poll
	for _, tc := range []struct {
		name           string
		upload, answer bool  // whether the client goes on sending, and takes the 2xx
		server         int64 // how many bytes the server takes before it closes
		want           time.Duration
		reason         string
	}{
		{"takes no answer but sends", true, false, 1 << 20, timeout, "write_timeout"},
		{"takes no answer and the server closes", true, false, 1, pace + lingerTimeout, abortReason(1)},
		{"takes data slowly", false, true, 1 << 20, data*time.Second + timeout, "idle_timeout"},
		{"takes data slowly while the server takes none", true, true, 0, timeout, "write_timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, conn := net.Pipe()
				peer, upstream := net.Pipe()
				s := &ClientSession{conn: conn, reqReader: newHeadReader(conn), cfg: Config{IdleTimeout: timeout}}
				req := &http.Request{Method: http.MethodConnect, Host: "example.test:443"}
				answer := &http.Response{ProtoMajor: 1, ProtoMinor: 1, StatusCode: http.StatusOK, Header: http.Header{}}
				s.commitTunnel(req, peer, newHeadReader(peer), answer, nil, false)
				start := time.Now()
				var wg sync.WaitGroup
				if tc.upload {
					wg.Go(func() {
						for {
							if _, err := client.Write([]byte("u")); err != nil {
								return
							}
							time.Sleep(pace)
						}
					})
				}
				if tc.server > 0 {
					wg.Go(func() {
						_, _ = io.CopyN(io.Discard, upstream, tc.server)
						_ = upstream.Close()
					})
				}
				last := make(chan time.Duration, 1)
				go func() {
					defer close(last)
					if !tc.answer {
						return
					}
					for head := ""; !strings.HasSuffix(head, "\r\n\r\n"); {
						var b [1]byte
						if _, err := client.Read(b[:]); err != nil {
							return
						}
						head += string(b[:])
					}
					wg.Go(func() { _, _ = upstream.Write(make([]byte, data)) })
					var at time.Duration
					for {
						time.Sleep(time.Second)
						if _, err := client.Read(make([]byte, 1)); err != nil {
							last <- at
							return
						}
						at = time.Since(start)
					}
				}()
				s.tunnel.run()
				if took := time.Since(start); took != tc.want || s.tunnel.reason != tc.reason {
					t.Errorf("the tunnel ended after %v with %q, want %v and %q", took, s.tunnel.reason, tc.want, tc.reason)
				}
				if got := <-last; got > tc.want {
					t.Errorf("the client still got bytes after %v", got)
				}
				_ = client.Close()
				_ = upstream.Close()
				wg.Wait()
			})
		})
	}
}
