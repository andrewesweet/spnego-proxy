package contract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"
)

// runLaterRequests checks what follows a good exchange on the same connection:
// a 400 for a malformed request, and silence when there is no request.
func runLaterRequests(ctx context.Context, cc *CaseContext) error {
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
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-read-timeout", "2s")
	if err != nil {
		return err
	}
	defer p.Stop()

	rows := []struct {
		name, second string
		end          bool // the client ends its stream after it
		answered     bool
	}{
		{"no request line", "NONSENSE\r\n\r\n", false, true},
		{"no Host", "GET http://example.com/two HTTP/1.1\r\n\r\n", false, true},
		{"two Content-Length values", "POST http://example.com/two HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", false, true},
		{"nothing until the timeout", "", false, false},
		{"half a header section", "GET http://example.com/two HTTP/1.1\r\nHo", true, false},
	}
	results := make(chan error, len(rows))
	for _, row := range rows {
		go func() {
			if err := laterRequest(p.Addr, row.second, row.end, row.answered); err != nil {
				results <- fmt.Errorf("%s: %w", row.name, err)
				return
			}
			results <- nil
		}()
	}
	var failures []error
	for range rows {
		failures = append(failures, <-results)
	}
	for _, r := range up.Requests() {
		if strings.HasSuffix(r.Target, "/two") {
			failures = append(failures, fmt.Errorf("the malformed later request reached the upstream: %s %s", r.Method, r.Target))
		}
	}
	return errors.Join(failures...)
}

func laterRequest(addr, second string, end, answered bool) error {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "GET http://example.com/one HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		return err
	}
	if m, err := ReadResponse(br, false); err != nil || m.StatusCode != 200 {
		return fmt.Errorf("first exchange: %v, %w", m, err)
	}
	if _, err := io.WriteString(conn, second); err != nil {
		return err
	}
	if end {
		if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
			return err
		}
	}
	if answered {
		m, err := ReadResponse(br, false)
		if err != nil {
			return fmt.Errorf("want a 400, got no response: %w", err)
		}
		if m.StatusCode != 400 || !strings.Contains(m.Joined("Proxy-Status"), "error=http_request_error") {
			return fmt.Errorf("want 400 http_request_error, got %d with Proxy-Status %q", m.StatusCode, m.Joined("Proxy-Status"))
		}
	}
	rest, err := io.ReadAll(br)
	if len(rest) > 0 {
		return fmt.Errorf("want the end of the connection, got %q", rest)
	}
	if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
		return errors.New("the connection stays open")
	}
	return nil
}

// runRouteChanges sends requests by the upstream proxy, directly and by the
// upstream proxy again on one client connection.
func runRouteChanges(ctx context.Context, cc *CaseContext) error {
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
	target, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer target.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-noproxy", "127.0.0.1")
	if err != nil {
		return err
	}
	defer p.Stop()

	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(conn)
	hosts := []string{"example.com", target.Addr, "example.com", target.Addr, "example.com"}
	for i, host := range hosts {
		if _, err := fmt.Fprintf(conn, "GET http://%s/%d HTTP/1.1\r\nHost: %s\r\n\r\n", host, i, host); err != nil {
			return fmt.Errorf("request %d to %s: %w", i, host, err)
		}
		m, err := ReadResponse(br, false)
		if err != nil {
			return fmt.Errorf("request %d to %s: %w", i, host, err)
		}
		if m.StatusCode != 200 {
			return fmt.Errorf("request %d to %s: want 200, got %d", i, host, m.StatusCode)
		}
	}
	targets := func(u *RecordingUpstream) string {
		var out []string
		for _, r := range u.Requests() {
			out = append(out, r.Target)
		}
		return strings.Join(out, " ")
	}
	if got, want := targets(up), "http://example.com/0 http://example.com/2 http://example.com/4"; got != want {
		return fmt.Errorf("upstream proxy: want the targets %q, got %q", want, got)
	}
	if got, want := targets(target), "/1 /3"; got != want {
		return fmt.Errorf("direct target: want the targets %q, got %q", want, got)
	}
	return nil
}

const (
	bulkBytes  = 256 << 20
	bulkGrowth = 16 << 20
)

// runTunnelMemory keeps a tunnel busy with a reader that is a little slower
// than the sender. A buffer that is only emptied when it runs dry then grows
// with every byte.
func runTunnelMemory(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	target, stop, err := startRawTarget(func(c net.Conn) {
		block := make([]byte, 256<<10)
		for sent := 0; sent < bulkBytes; sent += len(block) {
			if _, err := c.Write(block); err != nil {
				return
			}
		}
	})
	if err != nil {
		return err
	}
	defer stop()
	p, err := cc.startProxy(ctx, k, "127.0.0.1:1", nil, "-noproxy", "*", "-connect-ports", "*", "-idle-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()
	// Segments and a window as on Ethernet. With the 64 KiB segments of loopback
	// the proxy's socket takes all that is waiting at once, which hides the fault.
	d := net.Dialer{Timeout: 5 * time.Second, Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		err := rc.Control(func(fd uintptr) {
			serr = errors.Join(
				syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, 1460),
				syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 16<<10))
		})
		return errors.Join(err, serr)
	}}
	conn, err := d.DialContext(ctx, "tcp", p.Addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	if m, err := ReadResponse(br, true); err != nil || m.StatusCode != 200 {
		return fmt.Errorf("CONNECT: %v, %w", m, err)
	}
	start, err := p.Usage()
	if err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	var got, sampled int
	for {
		n, err := br.Read(buf)
		got += n
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("after %d of %d bytes: %w", got, bulkBytes, err)
		}
		if got-sampled < 8<<20 {
			continue
		}
		sampled = got
		now, err := p.Usage()
		if err != nil {
			return err
		}
		if grown := now.PSS - start.PSS; grown > bulkGrowth {
			return fmt.Errorf("the proxy grew by %d MiB after a tunnel had carried %d MiB, want at most %d MiB", grown>>20, got>>20, bulkGrowth>>20)
		}
	}
	if got != bulkBytes {
		return fmt.Errorf("want %d bytes, got %d", bulkBytes, got)
	}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "keepalive-3-later-requests", Catalogue: "FEAT-KEEPALIVE-3", Parallel: true,
		Catches: "drops a malformed later request without the 400 it is owed, or answers when no request came",
		Run:     runLaterRequests})
	registerCoded(CodedCase{ID: "keepalive-6-route-changes", Catalogue: "FEAT-KEEPALIVE-6.wire", Parallel: true,
		Catches: "treats a reused upstream connection as a direct one after a direct request, or the reverse",
		Run:     runRouteChanges})
	registerCoded(CodedCase{ID: "tunnel-5-memory", Catalogue: "FEAT-TUNNEL-5",
		Catches: "keeps the bytes that a busy tunnel has already sent",
		Run:     runTunnelMemory})
}
