package contract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func directTunnel(ctx context.Context, cc *CaseContext, k *env.KDC, targetAddr string, idle string, extra ...string) (*env.Proxy, net.Conn, *bufio.Reader, error) {
	flags := []string{"-noproxy", "*", "-connect-ports", "*"}
	if idle != "" {
		flags = append(flags, "-idle-timeout", idle)
	}
	flags = append(flags, extra...)
	// Upstream address is unused on the direct path.
	p, err := cc.startProxy(ctx, k, "127.0.0.1:1", nil, flags...)
	if err != nil {
		return nil, nil, nil, err
	}
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		_ = p.Stop()
		return nil, nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT "+targetAddr+" HTTP/1.1\r\nHost: "+targetAddr+"\r\n\r\n"); err != nil {
		_ = conn.Close()
		_ = p.Stop()
		return nil, nil, nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, true)
	if err != nil {
		_ = conn.Close()
		_ = p.Stop()
		return nil, nil, nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	if resp.StatusCode != 200 {
		_ = conn.Close()
		_ = p.Stop()
		return nil, nil, nil, fmt.Errorf("CONNECT status: want 200, got %d body %q", resp.StatusCode, string(resp.Body))
	}
	return p, conn, br, nil
}

func startRawTarget(handler func(conn net.Conn)) (string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	var mu sync.Mutex
	var conns []net.Conn
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Go(func() {
				defer c.Close()
				handler(c)
			})
		}
	})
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
		wg.Wait()
	}
	return ln.Addr().String(), stop, nil
}

func runTunnelIdleTimeout(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	// Target: simple discard/echo server.
	targetAddr, stopTarget, err := startRawTarget(func(c net.Conn) {
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				_, _ = c.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	})
	if err != nil {
		return err
	}
	defer stopTarget()

	// 1. Idle tunnel closes within generous bound: T + F + 1 s.
	p, conn, br, err := directTunnel(ctx, cc, k, targetAddr, "200ms")
	if err != nil {
		return err
	}
	const idleDeadline = 200*time.Millisecond + 5*time.Second + time.Second
	_ = conn.SetReadDeadline(time.Now().Add(idleDeadline))
	t0 := time.Now()
	one := make([]byte, 1)
	n, rerr := br.Read(one)
	elapsed := time.Since(t0)
	_ = conn.Close()
	_ = p.Stop()
	if n > 0 {
		return fmt.Errorf("idle tunnel received unexpected data %q", string(one[:n]))
	}
	if rerr == nil {
		return errors.New("idle tunnel read returned no data and no error")
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		return fmt.Errorf("idle tunnel stayed open >%s despite -idle-timeout 200ms (want T+F+1s)", idleDeadline)
	}
	if elapsed < 100*time.Millisecond {
		return fmt.Errorf("idle tunnel closed after only %s, before idle-timeout 200ms", elapsed)
	}

	// Parts 2 to 4 last 1.6 s to 2 s and pause for at most 200 ms, so a busy
	// machine must stall for 800 ms before the 1 s limit closes the tunnel.

	// 2. Periodic progress keeps tunnel open past the timeout.
	p, conn, br, err = directTunnel(ctx, cc, k, targetAddr, "1s")
	if err != nil {
		return err
	}
	for i := 0; i < 8; i++ {
		msg := fmt.Sprintf("ping-%d", i)
		if _, err := io.WriteString(conn, msg); err != nil {
			_ = conn.Close()
			_ = p.Stop()
			return fmt.Errorf("progress tunnel write %d: %w", i, err)
		}
		buf := make([]byte, len(msg))
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(br, buf); err != nil {
			_ = conn.Close()
			_ = p.Stop()
			return fmt.Errorf("progress tunnel echo %d: %w", i, err)
		}
		if string(buf) != msg {
			_ = conn.Close()
			_ = p.Stop()
			return fmt.Errorf("progress echo: want %q, got %q", msg, string(buf))
		}
		time.Sleep(200 * time.Millisecond)
	}
	_ = conn.Close()
	_ = p.Stop()

	// 3. One-way upload lasting longer than the timeout completes intact.
	const chunks = 20
	const chunk = "UPLOAD-CHUNK-0123456789"
	gotUpload := make(chan []byte, 1)
	target2, stopTarget2, err := startRawTarget(func(c net.Conn) {
		data, _ := io.ReadAll(c)
		gotUpload <- data
	})
	if err != nil {
		return err
	}
	defer stopTarget2()
	p, conn, _, err = directTunnel(ctx, cc, k, target2, "1s")
	if err != nil {
		return err
	}
	for i := 0; i < chunks; i++ {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(conn, chunk); err != nil {
			_ = conn.Close()
			_ = p.Stop()
			return fmt.Errorf("one-way upload write %d: %w (tunnel closed by idle timeout?)", i, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	select {
	case data := <-gotUpload:
		if string(data) != strings.Repeat(chunk, chunks) {
			_ = conn.Close()
			_ = p.Stop()
			return fmt.Errorf("one-way upload: got %d bytes, want %d", len(data), len(chunk)*chunks)
		}
	case <-time.After(4 * time.Second):
		_ = conn.Close()
		_ = p.Stop()
		return errors.New("one-way upload target did not receive EOF in time")
	}
	_ = conn.Close()
	_ = p.Stop()

	// 4. One-way slow download lasting longer than timeout arrives intact.
	const downChunks = 20
	downPayload := strings.Repeat("DOWNLOAD-CHUNK-0123", downChunks)
	target3, stopTarget3, err := startRawTarget(func(c net.Conn) {
		for i := 0; i < downChunks; i++ {
			_, _ = io.WriteString(c, "DOWNLOAD-CHUNK-0123")
			time.Sleep(100 * time.Millisecond)
		}
	})
	if err != nil {
		return err
	}
	defer stopTarget3()
	p, conn, br, err = directTunnel(ctx, cc, k, target3, "1s")
	if err != nil {
		return err
	}
	// Read while the target slowly writes; TCP buffers feedback into transport
	// progress, so the whole payload must arrive after > timeout.
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	data, err := io.ReadAll(br)
	_ = conn.Close()
	_ = p.Stop()
	if err != nil {
		return fmt.Errorf("slow download read: %w (got %d bytes)", err, len(data))
	}
	if string(data) != downPayload {
		return fmt.Errorf("slow download: got %d bytes, want %d", len(data), len(downPayload))
	}

	// 5. -idle-timeout 0 disables idle closure.
	p, conn, br, err = directTunnel(ctx, cc, k, targetAddr, "0")
	if err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
	buf := make([]byte, 1)
	n, rerr = br.Read(buf)
	_ = conn.Close()
	_ = p.Stop()
	if n > 0 {
		return fmt.Errorf("timeout=0 tunnel got unexpected data %q", string(buf[:n]))
	}
	if rerr == nil {
		return errors.New("timeout=0 read returned no data and no error")
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		return nil // still open after 600ms, good
	}
	return fmt.Errorf("timeout=0 tunnel closed: %v", rerr)
}

// runTunnelStalledReader checks that a side that stops reading ends the tunnel
// even while it keeps sending a byte now and then. The target stalls first,
// then the client.
func runTunnelStalledReader(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	const limit = 10 * time.Second // with -idle-timeout 1s
	trickle := func(c net.Conn) {
		for {
			if _, err := io.WriteString(c, "a"); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	flood := func(c net.Conn) {
		go func() { _, _ = io.Copy(io.Discard, c) }()
		chunk := make([]byte, 32*1024)
		for {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}
	for _, side := range []struct {
		name           string
		target, client func(net.Conn)
	}{{"target", trickle, flood}, {"client", flood, trickle}} {
		targetDone := make(chan struct{})
		addr, stopTarget, err := startRawTarget(func(c net.Conn) {
			defer close(targetDone)
			side.target(c)
		})
		if err != nil {
			return err
		}
		p, conn, _, err := directTunnel(ctx, cc, k, addr, "1s")
		if err != nil {
			stopTarget()
			return err
		}
		_ = conn.SetDeadline(time.Time{})
		clientDone := make(chan struct{})
		go func() { defer close(clientDone); side.client(conn) }()
		late := time.After(limit)
		for end, done := range map[string]chan struct{}{"target": targetDone, "client": clientDone} {
			select {
			case <-done:
			case <-late:
				err = fmt.Errorf("the %s stopped reading: connection to the %s still open after %s with -idle-timeout 1s", side.name, end, limit)
			}
			if err != nil {
				break
			}
		}
		_ = conn.Close()
		_ = p.Stop()
		stopTarget()
		if err != nil {
			return err
		}
	}
	return nil
}

func runTunnelHalfClose(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	const req = "request-payload"
	const reply = "reverse-reply-after-eof"
	targetAddr, stopTarget, err := startRawTarget(func(c net.Conn) {
		data, _ := io.ReadAll(c)
		if string(data) != req {
			return
		}
		_, _ = io.WriteString(c, reply)
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	})
	if err != nil {
		return err
	}
	defer stopTarget()
	for _, idle := range []string{"0", "2s"} {
		p, conn, br, err := directTunnel(ctx, cc, k, targetAddr, idle)
		if err != nil {
			return err
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, req); err != nil {
			_ = conn.Close()
			_ = p.Stop()
			return err
		}
		cw, ok := conn.(interface{ CloseWrite() error })
		if !ok {
			_ = conn.Close()
			_ = p.Stop()
			return errors.New("client conn cannot CloseWrite")
		}
		if err := cw.CloseWrite(); err != nil {
			_ = conn.Close()
			_ = p.Stop()
			return err
		}
		got, err := io.ReadAll(br)
		_ = conn.Close()
		_ = p.Stop()
		if err != nil {
			return fmt.Errorf("half-close idle=%s: read reply: %w (got %q)", idle, err, string(got))
		}
		if string(got) != reply {
			return fmt.Errorf("half-close idle=%s: reverse reply want %q, got %q", idle, reply, string(got))
		}
	}
	return nil
}

func runMaxConns(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	target, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer target.Close()
	p, err := cc.startProxy(ctx, k, target.Addr, nil, "-noproxy", "*", "-max-conns", "2")
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := WaitPseudonym(ctx, p); err != nil {
		return err
	}
	idle1, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer idle1.Close()
	idle2, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer idle2.Close()
	time.Sleep(200 * time.Millisecond)
	third, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("third dial: %w", err)
	}
	defer third.Close()
	host := strings.TrimPrefix(target.Addr, "http://")
	req := fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	if _, err := io.WriteString(third, req); err != nil {
		return err
	}
	// While 2 slots are full, the third connection must not be served, and the
	// accept loop blocks: a waiting client costs no CPU time.
	before, err := p.Usage()
	if err != nil {
		return err
	}
	_ = third.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	n, rerr := third.Read(buf)
	if n > 0 {
		return fmt.Errorf("max-conns=2: third connection was served while two idle connections held slots: %q", string(buf[:n]))
	}
	if rerr == nil {
		return errors.New("third read returned no data and no error")
	}
	if ne, ok := rerr.(net.Error); ok && !ne.Timeout() {
		return fmt.Errorf("third connection closed unexpectedly: %v", rerr)
	}
	after, err := p.Usage()
	if err != nil {
		return err
	}
	if used := after.CPU - before.CPU; used > 100*time.Millisecond {
		return fmt.Errorf("max-conns=2: the proxy used %v of CPU time in 1 s while a client waited for a slot, want it to block", used)
	}
	// Release one slot; the third must then be served.
	_ = idle1.Close()
	_ = third.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(io.MultiReader(strings.NewReader(""), third))
	resp, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("third response after freeing slot: %w", err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("third status: want 200, got %d", resp.StatusCode)
	}
	return nil
}

func runShutdownIdle(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	dead, err := freeClosedAddr()
	if err != nil {
		return err
	}
	p, err := cc.startProxy(ctx, k, dead, nil, "-drain-timeout", "3s")
	if err != nil {
		return err
	}
	defer p.Stop()
	idle, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer idle.Close()
	time.Sleep(150 * time.Millisecond)
	t0 := time.Now()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	// New connection must fail once listening socket closes.
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, derr := net.DialTimeout("tcp", p.Addr, 150*time.Millisecond)
		if derr != nil {
			break
		}
		_ = conn.Close()
		if time.Now().After(deadline) {
			return errors.New("proxy still accepting new connections after SIGTERM")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Idle connection closes promptly.
	_ = idle.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	n, rerr := idle.Read(buf)
	if n > 0 {
		return fmt.Errorf("idle connection got data on shutdown: %q", string(buf[:n]))
	}
	if rerr == nil || func() bool { ne, ok := rerr.(net.Error); return ok && ne.Timeout() }() {
		return fmt.Errorf("idle connection did not close promptly on shutdown: %v", rerr)
	}
	code, err := p.Wait(5 * time.Second)
	if err != nil {
		return fmt.Errorf("wait for exit: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("exit code after SIGTERM: want 0, got %d", code)
	}
	if time.Since(t0) > 4*time.Second {
		return fmt.Errorf("idle shutdown took %s, expected prompt drain", time.Since(t0))
	}
	logs := string(p.Stderr())
	for _, want := range []string{"shutting down, draining connections...", "all connections drained"} {
		if !strings.Contains(logs, want) {
			return fmt.Errorf("stderr missing %q:\n%s", want, tailLines(logs, 20))
		}
	}
	return nil
}

func runShutdownBusy(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	// Raw origin that holds the response until released.
	gotReq := make(chan struct{})
	release := make(chan struct{})
	originAddr, stopOrigin, err := startRawTarget(func(c net.Conn) {
		br := bufio.NewReader(c)
		_, err := ReadRequest(br, false)
		if err != nil {
			return
		}
		close(gotReq)
		<-release
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
	})
	if err != nil {
		return err
	}
	defer stopOrigin()
	p, err := cc.startProxy(ctx, k, originAddr, nil, "-noproxy", "*", "-drain-timeout", "4s")
	if err != nil {
		return err
	}
	defer p.Stop()
	host := originAddr
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)); err != nil {
		return err
	}
	select {
	case <-gotReq:
	case <-time.After(4 * time.Second):
		return errors.New("origin did not receive in-flight request")
	}
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("busy in-flight response on shutdown: %w", err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "done" {
		return fmt.Errorf("busy response: want 200 done, got %d %q", resp.StatusCode, string(resp.Body))
	}
	// After the response, the proxy must close the connection (no further
	// request served) and exit 0.
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	one := make([]byte, 1)
	n, rerr := br.Read(one)
	if n > 0 {
		return fmt.Errorf("busy connection had extra bytes %q after response", string(one[:n]))
	}
	if rerr == nil {
		return errors.New("busy connection read returned no error")
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		return errors.New("busy connection stayed open after shutdown response")
	}
	code, err := p.Wait(5 * time.Second)
	if err != nil {
		return fmt.Errorf("wait for busy exit: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("busy shutdown exit code: want 0, got %d", code)
	}
	logs := string(p.Stderr())
	if !strings.Contains(logs, "all connections drained") {
		return fmt.Errorf("stderr missing all connections drained:\n%s", tailLines(logs, 20))
	}
	return nil
}

func runShutdownDrainTimeout(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	gotReq := make(chan struct{})
	hold := make(chan struct{})
	originAddr, stopOrigin, err := startRawTarget(func(c net.Conn) {
		br := bufio.NewReader(c)
		_, err := ReadRequest(br, false)
		if err != nil {
			return
		}
		close(gotReq)
		<-hold
	})
	if err != nil {
		return err
	}
	defer stopOrigin()
	defer close(hold)
	p, err := cc.startProxy(ctx, k, originAddr, nil, "-noproxy", "*", "-drain-timeout", "300ms")
	if err != nil {
		return err
	}
	defer p.Stop()
	host := originAddr
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)); err != nil {
		return err
	}
	select {
	case <-gotReq:
	case <-time.After(4 * time.Second):
		return errors.New("origin did not receive held request")
	}
	t0 := time.Now()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	code, err := p.Wait(5 * time.Second)
	if err != nil {
		return fmt.Errorf("proxy did not exit after drain timeout: %w", err)
	}
	elapsed := time.Since(t0)
	if code != 0 {
		return fmt.Errorf("drain timeout exit code: want 0, got %d", code)
	}
	if elapsed < 200*time.Millisecond {
		return fmt.Errorf("drain timeout fired after only %s, before 300ms", elapsed)
	}
	if elapsed > 4*time.Second {
		return fmt.Errorf("drain timeout exit took %s", elapsed)
	}
	logs := string(p.Stderr())
	if !strings.Contains(logs, "drain timeout exceeded, forcing exit") {
		return fmt.Errorf("stderr missing drain timeout warning:\n%s", tailLines(logs, 20))
	}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "tunnel-stalled-reader", Parallel: true, Catalogue: "FEAT-TUNNEL-1.wire", Catches: "keeps a tunnel open while one side reads nothing, because that side still sends", Run: runTunnelStalledReader})
	registerCoded(CodedCase{ID: "tunnel-idle-timeout", Parallel: true, Catalogue: "FEAT-TUNNEL-1.wire", Catches: "closes active/one-way tunnel too early, keeps idle tunnel open, or fails timeout=0", Run: runTunnelIdleTimeout})
	registerCoded(CodedCase{ID: "tunnel-half-close", Catalogue: "STD-D2.2", Catches: "full-closes on client EOF so reverse reply is lost", Run: runTunnelHalfClose})
	registerCoded(CodedCase{ID: "tunnel-half-close-feature", Catalogue: "FEAT-TUNNEL-2.wire", Catches: "does not propagate half-close with timeout enabled/disabled", Run: runTunnelHalfClose})
	registerCoded(CodedCase{ID: "max-conns", Catalogue: "FEAT-LIMITS-1", Catches: "serves more connections than -max-conns, fails to release a slot, or spins while a client waits for one", Run: runMaxConns})
	registerCoded(CodedCase{ID: "shutdown-idle", Catalogue: "FEAT-SHUTDOWN-1", Catches: "does not close listener/idle connection or exits non-zero on SIGTERM", Run: runShutdownIdle})
	registerCoded(CodedCase{ID: "shutdown-busy", Catalogue: "FEAT-SHUTDOWN-2", Catches: "drops in-flight response or fails to close busy connection on shutdown", Run: runShutdownBusy})
	registerCoded(CodedCase{ID: "shutdown-drain-timeout", Catalogue: "FEAT-SHUTDOWN-3", Catches: "does not force exit with warning after drain timeout", Run: runShutdownDrainTimeout})
}
