package proxy

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// RFC 9110 §5.5, RFC 9112 §11.1: an interim response with a forbidden header octet must not be serialized.
func TestD3_InterimResponseHeaderBytesValidated(t *testing.T) {
	client, peer := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = peer.Close() }()

	req, err := http.NewRequest(http.MethodGet, "http://example.test/", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}

	upstream := newHeadReader(strings.NewReader(
		"HTTP/1.1 103 Early Hints\r\nX-Evil: foo\rInjected: 1\r\n\r\n" +
			"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	reads := 0
	readOne := func() (*http.Response, error) {
		reads++
		return readForwardableResponse(upstream, req, "test")
	}

	received := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := peer.Read(buf)
		received <- string(buf[:n])
	}()

	resp, clientErr, rerr := readThroughInterim(client, req, readOne, nil)
	_ = client.Close()
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if !errors.Is(rerr, errMalformedResponse) {
		t.Fatalf("readThroughInterim error = %v, want errMalformedResponse", rerr)
	}
	if resp != nil || clientErr != nil {
		t.Fatalf("readThroughInterim = (resp %v, clientWriteErr %v), want both nil", resp, clientErr)
	}
	if reads != 1 {
		t.Errorf("readOne called %d times, want 1: reading must stop at the rejected interim response", reads)
	}
	if got := <-received; got != "" {
		t.Errorf("client received %q, want nothing: a rejected interim response must not be serialized", got)
	}
}

type writeCancellationReleaser struct {
	net.Conn
	release func()
}

func (c writeCancellationReleaser) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() {
		c.release()
	}
	return c.Conn.SetWriteDeadline(t)
}

// An early final response leaves unwritten body bytes ahead of the next request on
// the upstream connection, so the connection must not be reused.
func TestD3_ExpectRaceDoesNotReuseConnection(t *testing.T) {
	client, clientPeer := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = clientPeer.Close() }()
	upstream, upstreamPeer := net.Pipe()
	defer func() { _ = upstream.Close() }()
	defer func() { _ = upstreamPeer.Close() }()
	// net.Pipe is synchronous; drain both far ends so writes cannot block.
	go func() { _, _ = io.Copy(io.Discard, clientPeer) }()
	go func() { _, _ = io.Copy(io.Discard, upstreamPeer) }()

	req := &http.Request{
		Method:     http.MethodPost,
		URL:        &url.URL{Scheme: "http", Host: "example.test", Path: "/upload"},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{"Expect": {"100-continue"}},
		Body:       io.NopCloser(strings.NewReader("hello")),
	}
	final := &http.Response{
		Status:     "417 Expectation Failed",
		StatusCode: http.StatusExpectationFailed,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Body:       http.NoBody,
	}
	release := make(chan struct{})
	var once sync.Once
	releaseUpload := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseUpload) // never leave the upload goroutine blocked

	writeRequest := func() error {
		<-release
		return nil
	}

	resp, _, writeErr, clientErr, err := exchangeRequest(client, newHeadReader(client), newResponseConn(writeCancellationReleaser{Conn: upstream, release: releaseUpload}, 0), req, writeRequest, func() (*http.Response, error) {
		return final, nil
	})
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil || clientErr != nil || writeErr != nil {
		t.Fatalf("exchangeRequest = (err %v, clientWriteErr %v, requestWriteErr %v), want all nil", err, clientErr, writeErr)
	}
	if resp == nil {
		t.Fatal("exchangeRequest returned no response, want the early final response")
	}
	if !connectionWillClose(req, resp) {
		t.Errorf("connectionWillClose = false, want true: a final response that beat the Expect upload must not reuse the connection")
	}
}
