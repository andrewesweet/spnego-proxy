package contract

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

func runUpstreamRefused(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	// Port 1 on loopback is closed and, unlike fresh ephemeral ports on this
	// host's mirrored network stack, refuses immediately.
	p, err := cc.startProxy(ctx, k, "127.0.0.1:1", nil)
	if err != nil {
		return err
	}
	defer p.Stop()
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return fmt.Errorf("%w\nproxy stderr:\n%s", err, tailLines(string(p.Stderr()), 20))
	}
	if err := expectProxyError(m, 502, "connection_refused", refusedErrBody); err != nil {
		return err
	}
	if m.Joined("Via") != "" {
		return fmt.Errorf("proxy-generated error must not carry Via, got %q", m.Joined("Via"))
	}
	if m.Joined("Date") != "" {
		return fmt.Errorf("proxy-generated error must not carry Date, got %q", m.Joined("Date"))
	}
	return nil
}

func startStallListener() (net.Listener, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	var mu sync.Mutex
	var conns []net.Conn
	done := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	stop := func() {
		select {
		case <-done:
		default:
			close(done)
		}
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}
	return ln, stop, nil
}

func runTLSDialTimeout(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	ln, stop, err := startStallListener()
	if err != nil {
		return err
	}
	defer stop()
	p, err := cc.startProxy(ctx, k, ln.Addr().String(), nil, "-upstream-tls", "-dial-timeout", "150ms")
	if err != nil {
		return err
	}
	defer p.Stop()
	start := time.Now()
	m, err := sendRequestAndRead(p.Addr, testGET)
	if err != nil {
		return err
	}
	if time.Since(start) > 5*time.Second {
		return fmt.Errorf("dial timeout response took %s, expected within generous bound", time.Since(start))
	}
	if err := expectProxyError(m, 504, "connection_timeout", timeoutErrBody); err != nil {
		return err
	}
	return nil
}

func runD6PayloadGating(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	const clientPayload = "TLS-CLIENT-HELLO-BYTES"
	const serverPayload = "SERVER-TUNNEL-DATA"
	type result struct {
		early bool
		err   error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- result{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		br := bufio.NewReader(conn)
		m, err := ReadRequest(br, true)
		if err != nil {
			done <- result{err: fmt.Errorf("read CONNECT: %w", err)}
			return
		}
		if m.Method != "CONNECT" {
			done <- result{err: fmt.Errorf("want CONNECT, got %q", m.RequestLine)}
			return
		}
		// Wait to answer 200 and inspect whether payload arrived early.
		time.Sleep(150 * time.Millisecond)
		early := br.Buffered() > 0
		if !early {
			_ = conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
			pb, _ := br.Peek(1)
			early = len(pb) > 0
			_ = conn.SetReadDeadline(time.Time{})
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"+serverPayload); err != nil {
			done <- result{err: fmt.Errorf("write 200: %w", err)}
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, len(clientPayload))
		if _, err := io.ReadFull(br, buf); err != nil {
			done <- result{early: early, err: fmt.Errorf("read client payload after 200: %w", err)}
			return
		}
		if string(buf) != clientPayload {
			done <- result{early: early, err: fmt.Errorf("client payload: want %q, got %q", clientPayload, string(buf))}
			return
		}
		done <- result{early: early}
	}()
	p, err := cc.startProxy(ctx, k, ln.Addr().String(), nil)
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"+clientPayload); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, true)
	if err != nil {
		return fmt.Errorf("read proxy CONNECT response: %w", err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	if resp.Joined("Transfer-Encoding") != "" || resp.Joined("Content-Length") != "" {
		return fmt.Errorf("CONNECT 200 framing: want none, got CL=%q TE=%q", resp.Joined("Content-Length"), resp.Joined("Transfer-Encoding"))
	}
	got := make([]byte, len(serverPayload))
	if _, err := io.ReadFull(br, got); err != nil {
		return fmt.Errorf("read server payload: %w", err)
	}
	if string(got) != serverPayload {
		return fmt.Errorf("server payload: want %q, got %q", serverPayload, string(got))
	}
	r := <-done
	if r.err != nil {
		return r.err
	}
	if r.early {
		return errors.New("D6 violation: client payload reached upstream before the 2xx response")
	}
	return nil
}

func runE3ResponseFold(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(8 * time.Second))
			if _, err := ReadRequest(bufio.NewReader(c), false); err == nil {
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nX-Fold: a\r\n b\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			}
			_ = c.Close()
		}
	}()
	p, err := cc.startProxy(ctx, k, ln.Addr().String(), nil)
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(conn, "GET http://example.com/e3 HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		return err
	}
	// The raw head matters: a parser would hide a fold that was relayed.
	br := bufio.NewReader(conn)
	var head []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return fmt.Errorf("read response head after %q: %w", head, err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			return fmt.Errorf("E3 violation: folded line %q relayed", line)
		}
		head = append(head, line)
	}
	if len(head) > 0 && strings.HasPrefix(head[0], "HTTP/1.1 502 ") {
		return nil
	}
	if len(head) == 0 || !strings.HasPrefix(head[0], "HTTP/1.1 200 ") {
		return fmt.Errorf("want 200 or 502, got head %q", head)
	}
	for _, line := range head[1:] {
		name, value, _ := strings.Cut(line, ":")
		if strings.EqualFold(name, "X-Fold") {
			if f := strings.Fields(value); len(f) == 2 && f[0] == "a" && f[1] == "b" {
				return nil
			}
			return fmt.Errorf("X-Fold: want a and b joined by spaces, got %q", value)
		}
	}
	return fmt.Errorf("X-Fold missing from %q", head)
}

func runE1TECL(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil)
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	raw := "GET http://example.com/e1 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n0\r\n\r\n"
	if _, err := io.WriteString(conn, raw); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	// Connection must close after the exchange under the ruling.
	_ = conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	buf := make([]byte, 1)
	n, rerr := br.Read(buf)
	if n > 0 {
		return fmt.Errorf("unexpected extra bytes after E1 response: %q", string(buf[:n]))
	}
	if rerr == nil {
		return errors.New("read returned no data and no error")
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		return errors.New("E1 violation: connection stayed open after TE+CL request")
	}
	switch resp.StatusCode {
	case 200:
		reqs := up.Requests()
		if len(reqs) != 1 {
			return fmt.Errorf("forwarded E1: upstream saw %d requests, want 1", len(reqs))
		}
		if cl := reqs[0].Joined("Content-Length"); cl != "" {
			return fmt.Errorf("forwarded E1: upstream saw Content-Length %q, want removed", cl)
		}
		te := strings.ToLower(reqs[0].Joined("Transfer-Encoding"))
		if !strings.Contains(te, "chunked") {
			return fmt.Errorf("forwarded E1: upstream Transfer-Encoding %q, want chunked", te)
		}
		return nil
	case 400:
		if len(up.Requests()) != 0 {
			return fmt.Errorf("rejected E1: upstream saw %d requests, want 0", len(up.Requests()))
		}
		ps := resp.Joined("Proxy-Status")
		if !strings.HasPrefix(ps, "spnego-proxy; error=http_") {
			return fmt.Errorf("rejected E1: Proxy-Status want http_*, got %q", ps)
		}
		return nil
	default:
		return fmt.Errorf("E1 status: want 200 with CL removed or 400 rejected, got %d", resp.StatusCode)
	}
}

func runK11HeaderCRLF(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil)
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	raw := "GET http://example.com/e5b HTTP/1.1\r\nHost: example.com\r\nX-Evil: foo\r\n X-Continued: tab-folded\r\n\r\n"
	if _, err := io.WriteString(conn, raw); err != nil {
		return err
	}
	resp, err := ReadResponse(bufio.NewReader(conn), false)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		if len(up.Requests()) != 0 {
			return fmt.Errorf("rejected request: upstream saw %d requests, want 0", len(up.Requests()))
		}
		return nil
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("status: want 200 or 4xx, got %d", resp.StatusCode)
	}
	reqs := up.Requests()
	if len(reqs) == 0 {
		return errors.New("accepted request but upstream saw none")
	}
	for _, f := range reqs[0].Fields {
		if strings.ContainsAny(f.Value, "\r\n") {
			return fmt.Errorf("upstream header %s value contains CR/LF: %q", f.Name, f.Value)
		}
	}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "upstream-refused-502", Catalogue: "STD-L1", Catches: "upstream connection refusal returns wrong body/status or Via/Date header", Run: runUpstreamRefused})
	registerCoded(CodedCase{ID: "errors-connection-refused-body", Catalogue: "FEAT-ERRORS-3", Catches: "connection_refused error body wrong", Run: runUpstreamRefused})
	registerCoded(CodedCase{ID: "errors-connection-timeout-body", Catalogue: "FEAT-ERRORS-2", Catches: "TLS dial timeout does not return 504 connection_timeout exact body", Run: runTLSDialTimeout})
	registerCoded(CodedCase{ID: "l2-dial-timeout", Catalogue: "STD-L2.wire", Catches: "dial timeout does not return 504 connection_timeout exact body", Run: runTLSDialTimeout})
	registerCoded(CodedCase{ID: "tls-handshake-timeout", Catalogue: "FEAT-TLS-2", Catches: "TLS upstream handshake stall is not bounded by dial timeout / mapped wrong", Run: runTLSDialTimeout})
	registerCoded(CodedCase{ID: "d6-payload-gating", Catalogue: "STD-D6", Catches: "forwards CONNECT payload before upstream 2xx", Run: runD6PayloadGating})
	registerCoded(CodedCase{ID: "e3-response-obs-fold", Catalogue: "STD-E3", Catches: "relays a folded response header line, or drops or truncates its value", Run: runE3ResponseFold})
	registerCoded(CodedCase{ID: "e1-te-cl", Catalogue: "STD-E1", Catches: "forwards both CL and TE, keeps connection open, or fails to reject", Run: runE1TECL})
	registerCoded(CodedCase{ID: "k1-1-request-crlf", Catalogue: "STD-K1.1", Catches: "forwards CR/LF raw in upstream request header value", Run: runK11HeaderCRLF})
	_ = base64.StdEncoding
}

func runConnectionTerminated(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				time.Sleep(80 * time.Millisecond)
				_ = c.Close()
			}(c)
		}
	}()
	p, err := cc.startProxy(ctx, k, ln.Addr().String(), nil, "-dial-timeout", "5s")
	if err != nil {
		return err
	}
	defer p.Stop()
	// A large forwarded header forces the proxy's upstream write to block; the
	// upstream then resets the connection, producing connection_terminated.
	big := strings.Repeat("a", 1<<20)
	req := "GET http://example.com/big HTTP/1.1\r\nHost: example.com\r\nX-Big: " + big + "\r\n\r\n"
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	go func() { _, _ = io.WriteString(conn, req) }()
	br := bufio.NewReader(conn)
	m, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("read response: %w; proxy logs: %s", err, tailLines(string(p.Stderr()), 10))
	}
	if err := expectProxyError(m, 502, "connection_terminated", terminatedErrBody); err != nil {
		return err
	}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "errors-connection-terminated", Catalogue: "FEAT-ERRORS-9", Catches: "upstream write failure does not return 502 connection_terminated exact body", Run: runConnectionTerminated})
}
