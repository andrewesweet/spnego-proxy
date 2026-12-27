package proxy

import (
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// TestErrorAnswerSurvivesUnreadUpload checks that a client that is still
// sending its body gets the whole error answer. Closing a socket with unread
// bytes makes the kernel send a reset, and that can discard an answer the
// client has not read yet (RFC 9112 §9.6).
func TestErrorAnswerSurvivesUnreadUpload(t *testing.T) {
	addr, _, _ := startServeForTest(t, defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "test-token"}), time.Second)
	client := dialRawClient(t, addr)
	body := make([]byte, 64<<10)
	if _, err := io.WriteString(client, "POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\nX-Bad : v\r\nContent-Length: 1048576\r\n\r\n"); err != nil {
		t.Fatalf("write head: %v", err)
	}
	// The answer is on its way. Send more before reading it.
	for range 4 {
		if _, err := client.Write(body); err != nil {
			t.Fatalf("write body: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	assertExactProxyError(t, readAllUntilClose(t, client), http.StatusBadRequest, badRequestProxyStatus, "181", badRequestBody)
}

// TestLingerIsLimited checks that a client that never stops sending cannot hold
// its connection past the final drain F, that a signal to stop waits for that
// drain, and that D forces the connection closed when it passes first.
func TestLingerIsLimited(t *testing.T) {
	flood := func(client net.Conn) <-chan time.Duration {
		ended := make(chan time.Duration, 1)
		go func() {
			start := time.Now()
			for {
				if _, err := client.Write([]byte("x")); err != nil {
					ended <- time.Since(start)
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		return ended
	}
	for _, tc := range []struct {
		name         string
		shutdown     bool
		drainTimeout time.Duration
		want         time.Duration
	}{
		{"running", false, 10 * time.Second, lingerTimeout},
		{"shutdown before D", true, 10 * time.Second, lingerTimeout},
		{"D forces close", true, lingerTimeout / 2, lingerTimeout / 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, cancel, done := startServeForTest(t, defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "test-token"}), tc.drainTimeout)
			client := dialRawClient(t, addr)
			if _, err := io.WriteString(client, "CONNECT nowhere HTTP/1.1\r\nHost: nowhere\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			// The flood must outlive the final drain, not the dial deadline.
			if err := client.SetWriteDeadline(time.Now().Add(2*lingerTimeout + time.Second)); err != nil {
				t.Fatalf("set write deadline: %v", err)
			}
			ended := flood(client)
			if raw, err := io.ReadAll(client); len(raw) == 0 || err != nil && errors.Is(err, net.ErrClosed) {
				t.Fatalf("answer = %q, %v", raw, err)
			}
			if tc.shutdown {
				start := time.Now()
				cancel()
				waitServe(t, done, tc.want+time.Second)
				if got := time.Since(start); got < tc.want-time.Second || got > tc.want+time.Second {
					t.Errorf("shutdown returned after %v, want %v (D %v)", got, tc.want, tc.drainTimeout)
				}
			}
			select {
			case got := <-ended:
				if got < tc.want-time.Second || got > tc.want+time.Second {
					t.Errorf("the connection ended after %v, want %v (D %v)", got, tc.want, tc.drainTimeout)
				}
			case <-time.After(tc.want + time.Second):
				t.Errorf("the connection is still open after %v", tc.want+time.Second)
			}
		})
	}
}
