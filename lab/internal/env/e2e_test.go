package env

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/upstream"
)

func TestEndToEnd(t *testing.T) {
	k := startKDC(t)
	p, up := startProxyFor(t, k, Limits{CPUs: "0,2", MemoryMax: "1G", TasksMax: 256, Workers: 2},
		map[string]string{"GOMAXPROCS": "$WORKERS"})

	// One GET through the proxy; body hash is checked end to end.
	code, h, body := proxyGET(t, p.Addr, "http://any/bytes/1024?seed=42")
	if code != 200 {
		t.Fatalf("GET status = %d", code)
	}
	if len(body) != 1024 {
		t.Fatalf("GET body len = %d", len(body))
	}
	sum := sha256.Sum256(body)
	if h["x-body-sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("X-Body-SHA256 = %q, want %x", h["x-body-sha256"], sum)
	}

	// One CONNECT echo through the proxy.
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT echo:443 HTTP/1.1\r\nHost: echo:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	code, _ = readHead(t, br)
	if code != 200 {
		t.Fatalf("CONNECT status = %d", code)
	}
	payload := []byte("echo-through-proxy-payload-42")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo = %q, want %q", got, payload)
	}

	// The server updates its byte counters after the write returns, so the
	// client can finish reading before the count becomes visible.
	var st upstream.Stats
	waitUntil(t, 5*time.Second, "upstream counters to settle", func() bool {
		st = up.Stats()
		return st.Requests >= 2 && st.Connects >= 1 &&
			st.BytesOut >= int64(len(body)+len(payload)) &&
			st.BytesIn >= int64(len(payload))
	})
	if len(st.Violations) != 0 {
		t.Fatalf("violations = %v", st.Violations)
	}
	if st.Requests != 2 || st.Connects != 1 {
		t.Fatalf("upstream requests=%d connects=%d, want 2 and 1", st.Requests, st.Connects)
	}
	if st.BytesOut < int64(len(body)+len(payload)) {
		t.Fatalf("BytesOut = %d, want at least %d", st.BytesOut, len(body)+len(payload))
	}
	if st.BytesIn < int64(len(payload)) {
		t.Fatalf("BytesIn = %d, want at least %d", st.BytesIn, len(payload))
	}
	if len(st.TokenSample) == 0 || st.DistinctTokens != int64(len(st.TokenSample)) {
		t.Fatalf("tokens distinct=%d sample=%d", st.DistinctTokens, len(st.TokenSample))
	}
	for i, tok := range st.TokenSample {
		princ, err := VerifyToken(k, tok)
		if err != nil {
			t.Fatalf("token %d verify: %v", i, err)
		}
		if princ != "alice@TEST.LOCAL" {
			t.Fatalf("token %d principal = %q", i, princ)
		}
	}

	waitASReqs(t, k, 2)
	as, err := k.ASReqs()
	if err != nil {
		t.Fatal(err)
	}
	if as != 2 {
		t.Fatalf("AS_REQ lines = %d, want one login (2 lines)", as)
	}
	fmt.Printf("e2e: GET body=%d tokens=%d AS_REQ=%d TGS_REQ=%d\n", len(body), len(st.TokenSample), as, mustTGS(t, k))
}

func mustTGS(t *testing.T, k *KDC) int {
	t.Helper()
	n, err := k.TGSReqs()
	if err != nil {
		t.Fatal(err)
	}
	return n
}
