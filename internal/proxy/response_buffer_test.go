package proxy

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
)

// recordingConn records each write as one element.
type recordingConn struct {
	net.Conn
	writes []string
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.writes = append(c.writes, string(p))
	return len(p), nil
}

// TestResponseIsWrittenAtOnce checks that a response that has arrived whole
// reaches the client in one write.
func TestResponseIsWrittenAtOnce(t *testing.T) {
	const head = "HTTP/1.1 200 OK\r\nServer: test\r\nX-Other: 1\r\n"
	for name, message := range map[string]string{
		"length":  head + "Content-Length: 5\r\n\r\nhello",
		"chunked": head + "Transfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			near, far := net.Pipe()
			defer func() { _ = near.Close() }()
			go func() { _, _ = io.WriteString(far, message) }()
			server := newResponseConn(near, 0)
			req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
			resp, err := newHeadReader(server).readResponse(req) //nolint:bodyclose // it reads from the test's own connection
			if err != nil {
				t.Fatal(err)
			}
			client := &recordingConn{}
			if err := relayResponse(client, resp, server); err != nil {
				t.Fatal(err)
			}
			if len(client.writes) != 1 || !strings.Contains(client.writes[0], "he") {
				t.Errorf("writes = %q, want one with the body", client.writes)
			}
		})
	}
}

// TestStreamedResponseIsNotHeldBack checks that the client has every byte the
// server sent before the proxy waits for more, also in the middle of a chunk
// header.
func TestStreamedResponseIsNotHeldBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := net.Pipe()
		server := newResponseConn(near, 0)
		req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
		client := &recordingConn{}
		done := make(chan error, 1)
		go func() {
			resp, err := newHeadReader(server).readResponse(req) //nolint:bodyclose // it reads from the test's own connection
			if err == nil {
				err = relayResponse(client, resp, server)
			}
			done <- err
		}()
		for _, step := range []struct{ send, want string }{
			{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "\r\n\r\n"},
			{"5\r\nfirst\r\n0", "first"},
			{"006\r\nsecond", "second"},
		} {
			_, _ = io.WriteString(far, step.send)
			synctest.Wait()
			if got := strings.Join(client.writes, ""); !strings.Contains(got, step.want) {
				t.Errorf("after %q the client has %q", step.send, got)
			}
		}
		_, _ = io.WriteString(far, "\r\n0\r\n\r\n")
		if err := <-done; err != nil {
			t.Error(err)
		}
		_, _ = near.Close(), far.Close()
	})
}
