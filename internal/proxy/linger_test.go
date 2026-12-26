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
// its connection, and that shutdown does not wait for it.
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
	for _, shutdown := range []bool{false, true} {
		name := "running"
		if shutdown {
			name = "shutdown"
		}
		t.Run(name, func(t *testing.T) {
			addr, cancel, done := startServeForTest(t, defaultTestConfig("127.0.0.1:1", &stubTokenProvider{token: "test-token"}), 10*time.Second)
			client := dialRawClient(t, addr)
			if _, err := io.WriteString(client, "CONNECT nowhere HTTP/1.1\r\nHost: nowhere\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			ended := flood(client)
			if raw, err := io.ReadAll(client); len(raw) == 0 || err != nil && errors.Is(err, net.ErrClosed) {
				t.Fatalf("answer = %q, %v", raw, err)
			}
			if shutdown {
				start := time.Now()
				cancel()
				waitForDone(t, done)
				if got := time.Since(start); got > lingerTimeout/2 {
					t.Errorf("shutdown took %v", got)
				}
			}
			select {
			case got := <-ended:
				if got > lingerTimeout+time.Second {
					t.Errorf("the connection stayed open for %v, limit %v", got, lingerTimeout)
				}
			case <-time.After(lingerTimeout + 2*time.Second):
				t.Error("the connection is still open")
			}
		})
	}
}
