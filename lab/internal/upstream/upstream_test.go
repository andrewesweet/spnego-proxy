package upstream_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bulk"
	"github.com/andrewesweet/spnego-proxy/lab/internal/upstream"
)

func startServer(t *testing.T) *upstream.Server {
	t.Helper()
	s, err := upstream.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func dial(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, bufio.NewReader(c)
}

func readHead(t *testing.T, br *bufio.Reader) (int, map[string]string) {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		t.Fatalf("bad status line %q", line)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		t.Fatalf("bad status line %q", line)
	}
	headers := map[string]string{}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if ok {
			headers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
		}
	}
	return code, headers
}

func readBody(t *testing.T, br *bufio.Reader, headers map[string]string) []byte {
	t.Helper()
	n, _ := strconv.Atoi(headers["content-length"])
	b := make([]byte, n)
	if _, err := io.ReadFull(br, b); err != nil {
		t.Fatalf("read body: %v", err)
	}
	return b
}

func sendReq(t *testing.T, c net.Conn, req string) {
	t.Helper()
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatalf("write request: %v", err)
	}
}

func authReq(token, target string) string {
	return fmt.Sprintf("GET %s HTTP/1.1\r\nHost: any\r\nProxy-Authorization: Negotiate %s\r\n\r\n", target, token)
}

// The client can read the last byte before the server returns from
// Write and updates BytesOut. A close after the response follows both.
func waitForResponseEnd(t *testing.T, c net.Conn, br *bufio.Reader) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if b, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("want EOF after the body, got %q, %v", b, err)
	}
}

func TestGETBytesHashAndCounters(t *testing.T) {
	s := startServer(t)
	c, br := dial(t, s.Addr)
	sendReq(t, c, authReq("tok1", "http://any/bytes/1024?seed=7"))
	code, h := readHead(t, br)
	if code != 200 {
		t.Fatalf("status = %d", code)
	}
	body := readBody(t, br, h)
	if len(body) != 1024 {
		t.Fatalf("len = %d", len(body))
	}
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); h["x-body-sha256"] != got {
		t.Fatalf("X-Body-SHA256 = %q, want %q", h["x-body-sha256"], got)
	}

	sendReq(t, c, "GET /bytes/1024?seed=8 HTTP/1.1\r\nHost: any\r\nConnection: close\r\n\r\n")
	code, h2 := readHead(t, br)
	if code != 200 {
		t.Fatalf("second status = %d", code)
	}
	body2 := readBody(t, br, h2)
	sum2 := sha256.Sum256(body2)
	if h2["x-body-sha256"] != hex.EncodeToString(sum2[:]) {
		t.Fatal("second hash header mismatch")
	}
	if bytes.Equal(body, body2) {
		t.Fatal("different seeds produced the same body")
	}

	waitForResponseEnd(t, c, br)
	st := s.Stats()
	if st.Conns != 1 || st.Requests != 2 || st.Connects != 0 {
		t.Fatalf("counts = %+v", st)
	}
	if st.BytesIn != 0 || st.BytesOut != 2048 {
		t.Fatalf("bytes = in %d out %d", st.BytesIn, st.BytesOut)
	}
	if st.DistinctTokens != 1 {
		t.Fatalf("distinct tokens = %d", st.DistinctTokens)
	}
	if len(st.Violations) != 0 {
		t.Fatalf("violations = %v", st.Violations)
	}
	if len(st.TokenSample) != 1 || st.TokenSample[0] != "tok1" {
		t.Fatalf("token sample = %v", st.TokenSample)
	}
}

func TestBulkBodies(t *testing.T) {
	s := startServer(t)
	const seed, size = 7, 100_000 // no whole number of chunks
	stream := bulk.NewStream(seed, bulk.Chunk)
	var body bytes.Buffer
	if err := new(bulk.Writer).Write(&body, nil, &stream, 0, size); err != nil {
		t.Fatal(err)
	}
	proof := bulk.Proof(seed, size)
	changed := bytes.Clone(body.Bytes())
	changed[size-1] ^= 1
	for i, tc := range []struct {
		body  []byte
		right bool
	}{{body.Bytes(), true}, {changed, false}} {
		c, br := dial(t, s.Addr)
		sendReq(t, c, fmt.Sprintf("POST http://any/bulk HTTP/1.1\r\nHost: any\r\nProxy-Authorization: Negotiate up%d\r\nContent-Length: %d\r\n\r\n", i, size)+string(tc.body))
		code, h := readHead(t, br)
		if answer := string(readBody(t, br, h)); code != 200 || (answer == string(proof[:])) != tc.right {
			t.Fatalf("body %d: status %d, answer %q", i, code, answer)
		}
	}
	c, br := dial(t, s.Addr)
	sendReq(t, c, fmt.Sprintf("GET http://any/block/%d?seed=%d HTTP/1.1\r\nHost: any\r\nProxy-Authorization: Negotiate down\r\n\r\n", size, seed))
	code, h := readHead(t, br)
	if got := readBody(t, br, h); code != 200 || !bytes.Equal(got, body.Bytes()) {
		t.Fatalf("status %d, %d bytes that are not the stream", code, len(got))
	}
	st := s.Stats()
	if st.BytesIn != 2*size || st.BytesOut != size+2*64 {
		t.Fatalf("bytes in=%d out=%d", st.BytesIn, st.BytesOut)
	}
	if len(st.Violations) != 1 || st.Violations[upstream.ViolWrongBody] != 1 {
		t.Fatal(st.Violations)
	}
}

func TestMissingTokenGets407(t *testing.T) {
	s := startServer(t)
	c, br := dial(t, s.Addr)
	sendReq(t, c, "GET http://any/bytes/16 HTTP/1.1\r\nHost: any\r\n\r\n")
	code, _ := readHead(t, br)
	if code != 407 {
		t.Fatalf("status = %d, want 407", code)
	}
	st := s.Stats()
	if st.Violations[upstream.ViolMissingToken] != 1 {
		t.Fatalf("violations = %v", st.Violations)
	}
	if st.Requests != 1 || st.DistinctTokens != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestReplayedTokenIsViolation(t *testing.T) {
	s := startServer(t)
	for i := 0; i < 2; i++ {
		c, br := dial(t, s.Addr)
		sendReq(t, c, authReq("same-token", "http://any/bytes/64"))
		code, h := readHead(t, br)
		if code != 200 {
			t.Fatalf("conn %d status = %d", i, code)
		}
		readBody(t, br, h)
	}
	st := s.Stats()
	if st.Violations[upstream.ViolReusedToken] != 1 {
		t.Fatalf("violations = %v", st.Violations)
	}
	if st.DistinctTokens != 1 {
		t.Fatalf("distinct = %d, want 1", st.DistinctTokens)
	}
	if st.Conns != 2 || st.Requests != 2 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestLateTokenAndConnectOnUsedSocket(t *testing.T) {
	s := startServer(t)
	c, br := dial(t, s.Addr)
	sendReq(t, c, authReq("first", "http://any/bytes/16"))
	if code, h := readHead(t, br); code != 200 {
		t.Fatalf("first status = %d", code)
	} else {
		readBody(t, br, h)
	}
	sendReq(t, c, authReq("first", "http://any/bytes/16"))
	if code, h := readHead(t, br); code != 200 {
		t.Fatalf("late-token status = %d", code)
	} else {
		readBody(t, br, h)
	}
	sendReq(t, c, "CONNECT echo:443 HTTP/1.1\r\nHost: echo:443\r\n\r\n")
	if code, _ := readHead(t, br); code != 200 {
		t.Fatalf("connect status = %d", code)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "ping" {
		t.Fatalf("echo = %q", got)
	}
	st := s.Stats()
	if st.Violations[upstream.ViolLateToken] != 1 {
		t.Fatalf("late violations = %v", st.Violations)
	}
	if st.Violations[upstream.ViolConnectOnUsed] != 1 {
		t.Fatalf("connect violations = %v", st.Violations)
	}
}

func TestConnectBehaviours(t *testing.T) {
	s := startServer(t)

	echoConn, echoBR := dial(t, s.Addr)
	sendReq(t, echoConn, "CONNECT echo:443 HTTP/1.1\r\nHost: echo:443\r\nProxy-Authorization: Negotiate t-echo\r\n\r\n")
	if code, _ := readHead(t, echoBR); code != 200 {
		t.Fatalf("echo connect status = %d", code)
	}
	msg := []byte("hello-echo-1234567890")
	if _, err := echoConn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(echoBR, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q", got)
	}

	sinkConn, sinkBR := dial(t, s.Addr)
	sendReq(t, sinkConn, "CONNECT sink:443 HTTP/1.1\r\nHost: sink:443\r\nProxy-Authorization: Negotiate t-sink\r\n\r\n")
	if code, _ := readHead(t, sinkBR); code != 200 {
		t.Fatalf("sink connect status = %d", code)
	}
	if _, err := sinkConn.Write([]byte("discard me")); err != nil {
		t.Fatal(err)
	}
	_ = sinkConn.Close()

	srcConn, srcBR := dial(t, s.Addr)
	sendReq(t, srcConn, "CONNECT source:443 HTTP/1.1\r\nHost: source:443\r\nProxy-Authorization: Negotiate t-source\r\n\r\n")
	if code, _ := readHead(t, srcBR); code != 200 {
		t.Fatalf("source connect status = %d", code)
	}
	stream := make([]byte, 4096)
	if _, err := io.ReadFull(srcBR, stream); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(stream[:64], make([]byte, 64)) {
		t.Fatal("source stream was all zeros")
	}
	_ = srcConn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for {
		st := s.Stats()
		if st.BytesIn >= int64(len(msg)+len("discard me")) && st.BytesOut >= int64(len(msg)+4096) {
			if st.Connects != 3 || st.DistinctTokens != 3 {
				t.Fatalf("stats = %+v", st)
			}
			if len(st.Violations) != 0 {
				t.Fatalf("violations = %v", st.Violations)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats did not settle: %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func BenchmarkKeepAliveGET(b *testing.B) {
	s, err := upstream.Start("127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	const (
		clientReq = "GET http://any/bytes/1024?seed=1 HTTP/1.1\r\nHost: any\r\n\r\n"
		conns     = 64
	)
	b.SetBytes(1024)
	b.ReportAllocs()
	b.ResetTimer()
	var next atomic.Int64
	var wg sync.WaitGroup
	for cid := 0; cid < conns; cid++ {
		wg.Add(1)
		go func(cid int) {
			defer wg.Done()
			c, err := net.Dial("tcp", s.Addr)
			if err != nil {
				b.Error(err)
				return
			}
			defer c.Close()
			br := bufio.NewReaderSize(c, 64*1024)
			first := fmt.Sprintf("GET http://any/bytes/1024?seed=1 HTTP/1.1\r\nHost: any\r\nProxy-Authorization: Negotiate bench-token-%d\r\n\r\n", cid)
			if _, err := io.WriteString(c, first); err != nil {
				b.Error(err)
				return
			}
			scratch := make([]byte, 2048)
			readResp := func() error {
				for {
					line, err := br.ReadSlice('\n')
					if err != nil {
						return err
					}
					if len(line) <= 2 {
						break
					}
				}
				_, err := io.ReadFull(br, scratch[:1024])
				return err
			}
			if err := readResp(); err != nil {
				b.Error(err)
				return
			}
			req := []byte(clientReq)
			for next.Add(1) <= int64(b.N) {
				if _, err := c.Write(req); err != nil {
					b.Error(err)
					return
				}
				if err := readResp(); err != nil {
					b.Error(err)
					return
				}
			}
		}(cid)
	}
	wg.Wait()
}
