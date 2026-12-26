package contract

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func startRouteProxy(ctx context.Context, cc *CaseContext, k *env.KDC, direct bool, upstream string, flags ...string) (*env.Proxy, error) {
	if direct {
		flags = append([]string{"-noproxy", "*"}, flags...)
		upstream = "127.0.0.1:1"
	}
	return cc.startProxy(ctx, k, upstream, nil, flags...)
}

// readRawUntilClose reads a client response up to close. A read that stays
// open past the deadline is an error; a reset or EOF means the peer closed.
func readRawUntilClose(conn net.Conn, deadline time.Duration) ([]byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(deadline))
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err == nil {
			continue
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return out, fmt.Errorf("connection stayed open for %s", deadline)
		}
		return out, nil
	}
}

func parseRawResponseHead(head []byte) (int, []HeaderField, error) {
	br := bufio.NewReader(bytes.NewReader(head))
	line, err := readLineLimited(br, 1<<20)
	if err != nil {
		return 0, nil, err
	}
	_, code, _, err := parseStatusLine(line)
	if err != nil {
		return 0, nil, err
	}
	fields, _, err := parseFields(br)
	if err != nil {
		return 0, nil, err
	}
	return code, fields, nil
}

func rawHeaderValues(fields []HeaderField, name string) []string {
	var out []string
	for _, f := range fields {
		if strings.EqualFold(f.Name, name) {
			out = append(out, f.Value)
		}
	}
	return out
}

func hasChunkedHeader(fields []HeaderField) bool {
	for _, f := range rawHeaderValues(fields, "Transfer-Encoding") {
		for tok := range strings.SplitSeq(f, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "chunked") {
				return true
			}
		}
	}
	return false
}

// chunkedIncomplete reports whether body stops before the terminating zero
// chunk. A body that reaches the zero chunk is a complete message.
func chunkedIncomplete(body []byte) (bool, string) {
	rest := body
	for {
		i := bytes.Index(rest, []byte("\r\n"))
		if i < 0 {
			return true, "missing chunk size line"
		}
		line := string(rest[:i])
		rest = rest[i+2:]
		sizePart := line
		if j := strings.IndexByte(sizePart, ';'); j >= 0 {
			sizePart = sizePart[:j]
		}
		n, err := strconv.ParseInt(strings.TrimSpace(sizePart), 16, 64)
		if err != nil || n < 0 {
			return true, "truncated or malformed chunk size"
		}
		if n == 0 {
			return false, "terminating zero chunk received"
		}
		if int64(len(rest)) < n+2 {
			return true, fmt.Sprintf("chunk of %d bytes is incomplete", n)
		}
		rest = rest[n:]
		if !bytes.HasPrefix(rest, []byte("\r\n")) {
			return true, "chunk is not followed by CRLF"
		}
		rest = rest[2:]
	}
}

// checkIncompleteMessage accepts only a head plus framing that shows the
// message was cut short: a Content-Length past the bytes received, or a
// chunked body without its terminating chunk.
func checkIncompleteMessage(raw []byte) error {
	head, body, err := func() ([]byte, []byte, error) {
		idx := bytes.Index(raw, []byte("\r\n\r\n"))
		if idx < 0 {
			return nil, nil, fmt.Errorf("no complete response head (got %d bytes %q)", len(raw), string(raw))
		}
		return raw[:idx+4], raw[idx+4:], nil
	}()
	if err != nil {
		return err
	}
	code, fields, err := parseRawResponseHead(head)
	if err != nil {
		return fmt.Errorf("parse response head: %w", err)
	}
	if code != 200 {
		return fmt.Errorf("status: want the relayed 200 head, got %d", code)
	}
	if hasChunkedHeader(fields) {
		incomplete, detail := chunkedIncomplete(body)
		if !incomplete {
			return fmt.Errorf("response is a complete chunked message: %s (body %q)", detail, string(body))
		}
		return nil
	}
	if vals := rawHeaderValues(fields, "Content-Length"); len(vals) > 0 {
		n, err := strconv.ParseInt(strings.TrimSpace(vals[0]), 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid Content-Length %q", vals[0])
		}
		if int64(len(body)) < n {
			return nil
		}
		return fmt.Errorf("response is complete: Content-Length %d, received %d body bytes", n, len(body))
	}
	return fmt.Errorf("response closed without framing that shows it incomplete (body %q)", string(body))
}

func runLimits4StalledBody(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	for _, route := range []string{"upstream", "direct"} {
		for _, chunked := range []bool{false, true} {
			if err := runStalledBodyRoute(ctx, cc, k, route, chunked); err != nil {
				return err
			}
		}
	}
	return nil
}

func runStalledBodyRoute(ctx context.Context, cc *CaseContext, k *env.KDC, route string, chunked bool) error {
	direct := route == "direct"
	serverErr := make(chan error, 2)
	partial := "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello"
	framing := "content-length"
	if chunked {
		partial = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"
		framing = "chunked"
	}
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		br := bufio.NewReader(c)
		if _, err := ReadRequest(br, false); err != nil {
			serverErr <- fmt.Errorf("read request: %w", err)
			return
		}
		if _, err := io.WriteString(c, partial); err != nil {
			serverErr <- fmt.Errorf("write partial response: %w", err)
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
		buf := make([]byte, 1)
		n, err := c.Read(buf)
		if n > 0 {
			serverErr <- fmt.Errorf("proxy sent %q after the stall", string(buf[:n]))
			return
		}
		if err == nil {
			serverErr <- errors.New("read returned no data and no error")
			return
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			serverErr <- errors.New("proxy kept the server connection open after the stall")
			return
		}
		serverErr <- nil
	})
	if err != nil {
		return err
	}
	defer stop()
	p, err := startRouteProxy(ctx, cc, k, direct, addr, "-response-timeout", "1s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	req := "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
	if direct {
		req = "GET http://" + addr + "/ HTTP/1.1\r\nHost: " + addr + "\r\n\r\n"
	}
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return fmt.Errorf("%s/%s write request: %w", route, framing, err)
	}
	raw, rerr := readRawUntilClose(conn, 5*time.Second)
	_ = conn.Close()
	if rerr != nil {
		return fmt.Errorf("%s/%s stalled body: %w", route, framing, rerr)
	}
	if err := checkIncompleteMessage(raw); err != nil {
		return fmt.Errorf("%s/%s stalled body: %w", route, framing, err)
	}
	select {
	case err := <-serverErr:
		if err != nil {
			return fmt.Errorf("%s/%s stalled body server: %w", route, framing, err)
		}
	case <-time.After(2 * time.Second):
		return fmt.Errorf("%s/%s stalled body server did not finish", route, framing)
	}
	return nil
}

const slowUploadBody = "slowbody"

func runLimits4SlowUpload(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	for _, route := range []string{"upstream", "direct"} {
		if err := runSlowUploadRoute(ctx, cc, k, route); err != nil {
			return err
		}
	}
	return nil
}

func runSlowUploadRoute(ctx context.Context, cc *CaseContext, k *env.KDC, route string) error {
	direct := route == "direct"
	serverErr := make(chan error, 2)
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		req, err := ReadRequest(bufio.NewReader(c), false)
		if err != nil {
			serverErr <- fmt.Errorf("read request: %w", err)
			return
		}
		if string(req.Body) != slowUploadBody {
			serverErr <- fmt.Errorf("body %q, want %q", string(req.Body), slowUploadBody)
			return
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nserved"); err != nil {
			serverErr <- fmt.Errorf("write response: %w", err)
			return
		}
		serverErr <- nil
	})
	if err != nil {
		return err
	}
	defer stop()
	p, err := startRouteProxy(ctx, cc, k, direct, addr, "-response-timeout", "1s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	host := "example.com"
	if direct {
		host = addr
	}
	head := fmt.Sprintf("POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", host, host, len(slowUploadBody))
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, head); err != nil {
		return fmt.Errorf("%s slow upload head: %w", route, err)
	}
	// Send one byte per 400 ms: each gap is under the 1 s timeout, but the
	// whole upload lasts well over twice it.
	for i := 0; i < len(slowUploadBody); i++ {
		time.Sleep(400 * time.Millisecond)
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(conn, slowUploadBody[i:i+1]); err != nil {
			return fmt.Errorf("%s slow upload byte %d: %w", route, i, err)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := ReadResponse(bufio.NewReader(conn), false)
	if err != nil {
		return fmt.Errorf("%s slow upload response: %w", route, err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "served" {
		return fmt.Errorf("%s slow upload: want 200 served, got %d %q", route, resp.StatusCode, string(resp.Body))
	}
	select {
	case err := <-serverErr:
		if err != nil {
			return fmt.Errorf("%s slow upload server: %w", route, err)
		}
	case <-time.After(2 * time.Second):
		return fmt.Errorf("%s slow upload server did not finish", route)
	}
	return nil
}

func runLimits4Interim(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	for _, route := range []string{"upstream", "direct"} {
		if err := runInterimRoute(ctx, cc, k, route); err != nil {
			return err
		}
	}
	return nil
}

func runInterimRoute(ctx context.Context, cc *CaseContext, k *env.KDC, route string) error {
	direct := route == "direct"
	serverErr := make(chan error, 2)
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err := ReadRequest(bufio.NewReader(c), false); err != nil {
			serverErr <- fmt.Errorf("read request: %w", err)
			return
		}
		const hints = "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"
		for i := 0; i < 3; i++ {
			if i > 0 {
				time.Sleep(500 * time.Millisecond)
			}
			if _, err := io.WriteString(c, hints); err != nil {
				serverErr <- fmt.Errorf("write interim %d: %w", i, err)
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
			serverErr <- fmt.Errorf("write final: %w", err)
			return
		}
		serverErr <- nil
	})
	if err != nil {
		return err
	}
	defer stop()
	p, err := startRouteProxy(ctx, cc, k, direct, addr, "-response-timeout", "1s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	host := "example.com"
	if direct {
		host = addr
	}
	req := fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		return fmt.Errorf("%s interim write request: %w", route, err)
	}
	br := bufio.NewReader(conn)
	for i := 0; i < 3; i++ {
		_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		resp, err := ReadResponse(br, false)
		if err != nil {
			return fmt.Errorf("%s interim response %d: %w", route, i+1, err)
		}
		if resp.StatusCode != 103 {
			return fmt.Errorf("%s interim response %d: want 103, got %d", route, i+1, resp.StatusCode)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	resp, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("%s final response after interim: %w", route, err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "ok" {
		return fmt.Errorf("%s final response: want 200 ok, got %d %q", route, resp.StatusCode, string(resp.Body))
	}
	select {
	case err := <-serverErr:
		if err != nil {
			return fmt.Errorf("%s interim server: %w", route, err)
		}
	case <-time.After(2 * time.Second):
		return fmt.Errorf("%s interim server did not finish", route)
	}
	return nil
}

func runLimits4Disabled(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	for _, route := range []string{"upstream", "direct"} {
		if err := runDisabledRoute(ctx, cc, k, route); err != nil {
			return err
		}
	}
	return nil
}

func runDisabledRoute(ctx context.Context, cc *CaseContext, k *env.KDC, route string) error {
	direct := route == "direct"
	serverErr := make(chan error, 2)
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err := ReadRequest(bufio.NewReader(c), false); err != nil {
			serverErr <- fmt.Errorf("read request: %w", err)
			return
		}
		time.Sleep(2500 * time.Millisecond)
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nlate-ok"); err != nil {
			serverErr <- fmt.Errorf("write late response: %w", err)
			return
		}
		serverErr <- nil
	})
	if err != nil {
		return err
	}
	defer stop()
	p, err := startRouteProxy(ctx, cc, k, direct, addr, "-response-timeout", "0")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	host := "example.com"
	if direct {
		host = addr
	}
	req := fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		return fmt.Errorf("%s response-timeout=0 write: %w", route, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
	resp, err := ReadResponse(bufio.NewReader(conn), false)
	if err != nil {
		return fmt.Errorf("%s response-timeout=0 read late answer: %w", route, err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "late-ok" {
		return fmt.Errorf("%s response-timeout=0: want 200 late-ok, got %d %q", route, resp.StatusCode, string(resp.Body))
	}
	select {
	case err := <-serverErr:
		if err != nil {
			return fmt.Errorf("%s response-timeout=0 server: %w", route, err)
		}
	case <-time.After(2 * time.Second):
		return fmt.Errorf("%s response-timeout=0 server did not finish", route)
	}
	return nil
}

func runLimits4TunnelSilence(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	for _, route := range []string{"upstream", "direct"} {
		if err := runTunnelSilenceRoute(ctx, cc, k, route); err != nil {
			return err
		}
	}
	return nil
}

func runTunnelSilenceRoute(ctx context.Context, cc *CaseContext, k *env.KDC, route string) error {
	direct := route == "direct"
	serverErr := make(chan error, 2)
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		var r io.Reader = c
		if !direct {
			br := bufio.NewReader(c)
			if _, err := ReadRequest(br, false); err != nil {
				serverErr <- fmt.Errorf("read CONNECT: %w", err)
				return
			}
			if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				serverErr <- fmt.Errorf("write CONNECT 200: %w", err)
				return
			}
			r = br
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			serverErr <- fmt.Errorf("read tunnel ping after silence: %w", err)
			return
		}
		if string(buf) != "ping" {
			serverErr <- fmt.Errorf("tunnel got %q, want ping", string(buf))
			return
		}
		if _, err := c.Write(buf); err != nil {
			serverErr <- fmt.Errorf("write tunnel echo: %w", err)
			return
		}
		serverErr <- nil
	})
	if err != nil {
		return err
	}
	defer stop()
	p, err := startRouteProxy(ctx, cc, k, direct, addr,
		"-connect-ports", "*", "-response-timeout", "1s", "-idle-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	target := "example.com:443"
	if direct {
		target = addr
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		return fmt.Errorf("%s tunnel CONNECT write: %w", route, err)
	}
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := ReadResponse(br, true)
	if err != nil {
		return fmt.Errorf("%s tunnel CONNECT response: %w", route, err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s tunnel CONNECT: want 200, got %d", route, resp.StatusCode)
	}
	// The established tunnel is governed by -idle-timeout alone: remain
	// silent for more than twice the 1 s response timeout, then use it.
	time.Sleep(2500 * time.Millisecond)
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "ping"); err != nil {
		return fmt.Errorf("%s tunnel write after 2.5s silence: %w", route, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		return fmt.Errorf("%s tunnel echo after 2.5s silence: %w", route, err)
	}
	if string(buf) != "ping" {
		return fmt.Errorf("%s tunnel echo after silence: got %q", route, string(buf))
	}
	select {
	case err := <-serverErr:
		if err != nil {
			return fmt.Errorf("%s tunnel server: %w", route, err)
		}
	case <-time.After(2 * time.Second):
		return fmt.Errorf("%s tunnel server did not finish", route)
	}
	return nil
}

func waitListenerRefuses(addr string, deadline time.Duration) error {
	until := time.Now().Add(deadline)
	for {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return nil
		}
		_ = conn.Close()
		if time.Now().After(until) {
			return fmt.Errorf("proxy listener still accepts connections after %s", deadline)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func runShutdownBufferedUpstream(ctx context.Context, cc *CaseContext) error {
	return runShutdownBufferedRoute(ctx, cc, "upstream")
}

func runShutdownBufferedDirect(ctx context.Context, cc *CaseContext) error {
	return runShutdownBufferedRoute(ctx, cc, "direct")
}

func runShutdownBufferedRoute(ctx context.Context, cc *CaseContext, route string) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	direct := route == "direct"
	gotFirst := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	serverDone := make(chan struct{})
	var mu sync.Mutex
	var requests []*Message
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer func() {
			once.Do(func() { close(serverDone) })
		}()
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		br := bufio.NewReader(c)
		for {
			req, err := ReadRequest(br, false)
			if err != nil {
				return
			}
			mu.Lock()
			requests = append(requests, req)
			n := len(requests)
			mu.Unlock()
			if n == 1 {
				close(gotFirst)
				<-release
				if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone"); err != nil {
					return
				}
				continue
			}
			// Answer a leaked second request so the failure is visible.
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
		}
	})
	if err != nil {
		return err
	}
	defer stop()
	p, err := startRouteProxy(ctx, cc, k, direct, addr, "-drain-timeout", "10s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	host := "example.com"
	if direct {
		host = addr
	}
	reqOne := fmt.Sprintf("GET http://%s/one HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	reqTwo := fmt.Sprintf("GET http://%s/two HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, reqOne); err != nil {
		return fmt.Errorf("%s shutdown buffered: write request one: %w", route, err)
	}
	select {
	case <-gotFirst:
	case <-time.After(4 * time.Second):
		return fmt.Errorf("%s shutdown buffered: server did not receive request one", route)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, reqTwo); err != nil {
		return fmt.Errorf("%s shutdown buffered: write request two: %w", route, err)
	}
	// Let request two reach the proxy's socket before shutdown starts.
	time.Sleep(50 * time.Millisecond)
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	if err := waitListenerRefuses(p.Addr, 3*time.Second); err != nil {
		return fmt.Errorf("%s shutdown buffered: %w", route, err)
	}
	close(release)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("%s shutdown buffered: read answer one: %w", route, err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "done" {
		return fmt.Errorf("%s shutdown buffered: answer one want 200 done, got %d %q", route, resp.StatusCode, string(resp.Body))
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	one := make([]byte, 1)
	n, rerr := br.Read(one)
	if n > 0 {
		return fmt.Errorf("%s shutdown buffered: client got extra bytes after answer one: %q", route, string(one[:n]))
	}
	if rerr == nil {
		return fmt.Errorf("%s shutdown buffered: client read returned no data and no error", route)
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		return fmt.Errorf("%s shutdown buffered: client connection stayed open after answer one", route)
	}
	select {
	case <-serverDone:
	case <-time.After(2 * time.Second):
		return fmt.Errorf("%s shutdown buffered: server connection did not close", route)
	}
	code, err := p.Wait(5 * time.Second)
	if err != nil {
		return fmt.Errorf("%s shutdown buffered: proxy did not exit: %w", route, err)
	}
	if code != 0 {
		return fmt.Errorf("%s shutdown buffered: proxy exit code want 0, got %d", route, code)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 1 {
		var got []string
		for _, r := range requests {
			got = append(got, r.RequestLine)
		}
		return fmt.Errorf("%s shutdown buffered: server received %d requests (%q), request two must not be forwarded", route, len(requests), got)
	}
	return nil
}

const errHTTPRequestBody = "spnego-proxy error: http_request_error\n\nThe proxy could not read or parse the HTTP request.\n\nSuggested action: Verify the client is sending a well-formed HTTP request to the proxy.\n"

func runKeepalive4TimeoutWindow(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	p, err := cc.startProxy(ctx, k, "127.0.0.1:1", nil, "-read-timeout", "500ms")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	t0 := time.Now()
	_ = conn.SetReadDeadline(t0.Add(3 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("silent connection: %w", err)
	}
	elapsed := time.Since(t0)
	if elapsed < 400*time.Millisecond || elapsed > 3*time.Second {
		return fmt.Errorf("silent connection got 400 after %s, want between 0.4s and 3s", elapsed)
	}
	if resp.StatusCode != 400 {
		return fmt.Errorf("silent connection: want 400, got %d", resp.StatusCode)
	}
	if ps := resp.Joined("Proxy-Status"); ps != "spnego-proxy; error=http_request_error" {
		return fmt.Errorf("silent connection Proxy-Status: got %q", ps)
	}
	if string(resp.Body) != errHTTPRequestBody {
		return fmt.Errorf("silent connection body: got %q", string(resp.Body))
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	one := make([]byte, 1)
	n, rerr := br.Read(one)
	if n > 0 {
		return fmt.Errorf("silent connection got extra bytes %q after 400", string(one[:n]))
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		return errors.New("silent connection stayed open after 400")
	}
	return nil
}

func runKeepalive4SecondRequest(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	for _, route := range []string{"upstream", "direct"} {
		if err := runKeepalive4SecondRoute(ctx, cc, k, route); err != nil {
			return err
		}
	}
	return nil
}

func runKeepalive4SecondRoute(ctx context.Context, cc *CaseContext, k *env.KDC, route string) error {
	direct := route == "direct"
	serverErr := make(chan error, 2)
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(c)
		for i := 0; i < 2; i++ {
			if _, err := ReadRequest(br, false); err != nil {
				serverErr <- fmt.Errorf("read request %d: %w", i+1, err)
				return
			}
			body := "one"
			if i == 1 {
				body = "two"
			}
			if _, err := io.WriteString(c, fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n%s", body)); err != nil {
				serverErr <- fmt.Errorf("write response %d: %w", i+1, err)
				return
			}
		}
		serverErr <- nil
	})
	if err != nil {
		return err
	}
	defer stop()
	p, err := startRouteProxy(ctx, cc, k, direct, addr, "-read-timeout", "1s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	host := "example.com"
	if direct {
		host = addr
	}
	// Each wait is under the 1 s deadline, but both together are over it, so
	// the second request is served only if its deadline starts afresh.
	time.Sleep(600 * time.Millisecond)
	reqOne := fmt.Sprintf("GET http://%s/one HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, reqOne); err != nil {
		return fmt.Errorf("%s second request: write first: %w", route, err)
	}
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	resp, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("%s second request: first response: %w", route, err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "one" {
		return fmt.Errorf("%s second request: first response want 200 one, got %d %q", route, resp.StatusCode, string(resp.Body))
	}
	time.Sleep(600 * time.Millisecond)
	reqTwo := fmt.Sprintf("GET http://%s/two HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, reqTwo); err != nil {
		return fmt.Errorf("%s second request: write second: %w", route, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	resp, err = ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("%s second request: response to second: %w", route, err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "two" {
		return fmt.Errorf("%s second request: want 200 two, got %d %q", route, resp.StatusCode, string(resp.Body))
	}
	select {
	case err := <-serverErr:
		if err != nil {
			return fmt.Errorf("%s second request server: %w", route, err)
		}
	case <-time.After(2 * time.Second):
		return fmt.Errorf("%s second request server did not finish", route)
	}
	return nil
}

func runKeepalive4PartialHeader(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	for _, route := range []string{"upstream", "direct"} {
		if err := runKeepalive4PartialRoute(ctx, cc, k, route); err != nil {
			return err
		}
	}
	return nil
}

func runKeepalive4PartialRoute(ctx context.Context, cc *CaseContext, k *env.KDC, route string) error {
	direct := route == "direct"
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		if _, err := ReadRequest(bufio.NewReader(c), false); err != nil {
			return
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
			return
		}
		// Keep the server connection open until the proxy closes it for the
		// read timeout, so its close cannot end the client connection early.
		buf := make([]byte, 1)
		_, _ = c.Read(buf)
	})
	if err != nil {
		return err
	}
	defer stop()
	p, err := startRouteProxy(ctx, cc, k, direct, addr, "-read-timeout", "2s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	host := "example.com"
	if direct {
		host = addr
	}
	req := fmt.Sprintf("GET http://%s/one HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		return fmt.Errorf("%s partial header: write first: %w", route, err)
	}
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	resp, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("%s partial header: first response: %w", route, err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "ok" {
		return fmt.Errorf("%s partial header: first response want 200 ok, got %d %q", route, resp.StatusCode, string(resp.Body))
	}
	t0 := time.Now()
	time.Sleep(1200 * time.Millisecond)
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, fmt.Sprintf("GET http://%s/two HTTP/1.1\r\nHost: %s\r\n", host, host)); err != nil {
		return fmt.Errorf("%s partial header: write half header: %w", route, err)
	}
	// One deadline of 2 s ends here at 2 s. A proxy that starts a new one when
	// the header section begins to arrive would close at 3.2 s.
	_ = conn.SetReadDeadline(t0.Add(2800 * time.Millisecond))
	buf := make([]byte, 256)
	n, rerr := br.Read(buf)
	if n > 0 {
		return fmt.Errorf("%s partial header: got %q after a half header, want close without a response", route, string(buf[:n]))
	}
	if rerr == nil {
		return fmt.Errorf("%s partial header: read returned no data and no error", route)
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		return fmt.Errorf("%s partial header: connection still open 2.8s after the first exchange, the read timeout is 2s", route)
	}
	return nil
}

func runKeepalive4ShutdownIdle(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(12 * time.Second))
		br := bufio.NewReader(c)
		for {
			if _, err := ReadRequest(br, false); err != nil {
				return
			}
			if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
				return
			}
		}
	})
	if err != nil {
		return err
	}
	defer stop()
	p, err := cc.startProxy(ctx, k, addr, nil, "-read-timeout", "8s", "-drain-timeout", "10s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	resp, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("idle shutdown: first response: %w", err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "ok" {
		return fmt.Errorf("idle shutdown: first response want 200 ok, got %d %q", resp.StatusCode, string(resp.Body))
	}
	// Let the proxy enter its idle read loop before shutdown.
	time.Sleep(50 * time.Millisecond)
	t0 := time.Now()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	// Well under the 8 s read timeout, and long enough for a busy machine.
	_ = conn.SetReadDeadline(t0.Add(3 * time.Second))
	one := make([]byte, 1)
	n, rerr := br.Read(one)
	elapsed := time.Since(t0)
	if n > 0 {
		return fmt.Errorf("idle shutdown: got bytes %q from idle connection", string(one[:n]))
	}
	if rerr == nil {
		return errors.New("idle shutdown: read returned no data and no error")
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		return fmt.Errorf("idle connection stayed open %s after shutdown, read timeout is 8s", elapsed)
	}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "limits-4-stalled-body", Catalogue: "FEAT-LIMITS-4", Parallel: true,
		Catches: "lets a stalled body hang, or turns a partial body into a complete response",
		Run:     runLimits4StalledBody})
	registerCoded(CodedCase{ID: "limits-4-slow-upload", Catalogue: "FEAT-LIMITS-4", Parallel: true,
		Catches: "counts time spent receiving a slow client upload against the response timeout",
		Run:     runLimits4SlowUpload})
	registerCoded(CodedCase{ID: "limits-4-interim", Catalogue: "FEAT-LIMITS-4", Parallel: true,
		Catches: "does not restart the response wait for interim responses or restricts the whole response",
		Run:     runLimits4Interim})
	registerCoded(CodedCase{ID: "limits-4-disabled", Catalogue: "FEAT-LIMITS-4", Parallel: true,
		Catches: "-response-timeout 0 still times out a late answer",
		Run:     runLimits4Disabled})
	registerCoded(CodedCase{ID: "limits-4-tunnel-silence", Catalogue: "FEAT-LIMITS-4", Parallel: true,
		Catches: "applies -response-timeout to an established tunnel or closes it on silence",
		Run:     runLimits4TunnelSilence})
	registerCoded(CodedCase{ID: "shutdown-buffered-upstream", Catalogue: "FEAT-SHUTDOWN-3", Parallel: true,
		Catches: "forwards a buffered second request after shutdown begins on the upstream route",
		Run:     runShutdownBufferedUpstream})
	registerCoded(CodedCase{ID: "shutdown-buffered-direct", Catalogue: "FEAT-SHUTDOWN-3", Parallel: true,
		Catches: "forwards a buffered second request after shutdown begins on the direct route",
		Run:     runShutdownBufferedDirect})
	registerCoded(CodedCase{ID: "keepalive-4-timeout-window", Catalogue: "FEAT-KEEPALIVE-4", Parallel: true,
		Catches: "does not return 400 in the stated 0.4s..3s window for a 500ms read timeout",
		Run:     runKeepalive4TimeoutWindow})
	registerCoded(CodedCase{ID: "keepalive-4-second-request", Catalogue: "FEAT-KEEPALIVE-4", Parallel: true,
		Catches: "does not give the second request on a keep-alive connection its own deadline",
		Run:     runKeepalive4SecondRequest})
	registerCoded(CodedCase{ID: "keepalive-4-partial-header", Catalogue: "FEAT-KEEPALIVE-4", Parallel: true,
		Catches: "starts a second deadline when a half header section arrives, or answers it",
		Run:     runKeepalive4PartialHeader})
	registerCoded(CodedCase{ID: "keepalive-4-shutdown-idle", Catalogue: "FEAT-KEEPALIVE-4", Parallel: true,
		Catches: "waits for the read timeout to close an idle connection on shutdown",
		Run:     runKeepalive4ShutdownIdle})
}
