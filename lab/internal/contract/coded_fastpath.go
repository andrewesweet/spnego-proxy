package contract

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func fastPattern(n int, salt byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*31 + int(salt)*17) % 251)
	}
	return out
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func writeAllConn(c net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := c.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func runUnsolicitedAfterBulk(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	body := fastPattern(1<<20, 7)
	first := append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(body))), body...)
	first = append(first, []byte("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPOISON")...)
	server := func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(c)
		for {
			req, err := ReadRequest(br, false)
			if err != nil {
				return
			}
			out := []byte("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
			if strings.Contains(req.Target, "/one") {
				out = first
			}
			if err := writeAllConn(c, out); err != nil {
				return
			}
		}
	}

	type routeResult struct {
		direct bool
		err    error
	}
	results := make(chan routeResult, 2)
	for _, direct := range []bool{false, true} {
		go func(direct bool) {
			results <- routeResult{direct: direct, err: unsolicitedBulkRoute(ctx, cc, k, server, direct, body)}
		}(direct)
	}
	var failures []error
	for range 2 {
		r := <-results
		if r.err != nil {
			route := "upstream route"
			if r.direct {
				route = "direct route"
			}
			failures = append(failures, fmt.Errorf("%s: %w", route, r.err))
		}
	}
	return errors.Join(failures...)
}

func unsolicitedBulkRoute(ctx context.Context, cc *CaseContext, k *env.KDC, server func(net.Conn), direct bool, body []byte) error {
	addr, stop, err := startRawTarget(server)
	if err != nil {
		return err
	}
	defer stop()
	host, flags := "example.com", []string(nil)
	if direct {
		host, flags = addr, []string{"-noproxy", "*"}
	}
	p, err := cc.startProxy(ctx, k, addr, nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	reqOne := fmt.Sprintf("GET http://%s/one HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	reqTwo := fmt.Sprintf("GET http://%s/two HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)

	for _, pipelined := range []bool{false, true} {
		mode := "sequential"
		if pipelined {
			mode = "pipelined"
		}
		// In a pipeline the poison can reach the proxy just after it sent the second
		// request, and then no proxy can tell. That is rare, so it is allowed twice.
		allowed := 0
		if pipelined {
			allowed = 2
		}
		for i := 1; i <= 20; i++ {
			conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
			if err != nil {
				return fmt.Errorf("STD-I3: %s iteration %d dial: %w", mode, i, err)
			}
			_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
			br := bufio.NewReader(conn)
			firstWrite := reqOne
			if pipelined {
				firstWrite = reqOne + reqTwo
			}
			if _, err := io.WriteString(conn, firstWrite); err != nil {
				_ = conn.Close()
				return fmt.Errorf("STD-I3: %s iteration %d write first request: %w", mode, i, err)
			}
			m, err := ReadResponse(br, false)
			if err != nil {
				_ = conn.Close()
				return fmt.Errorf("STD-I3: %s iteration %d first response: %w", mode, i, err)
			}
			if m.StatusCode != 200 || !bytes.Equal(m.Body, body) {
				_ = conn.Close()
				return fmt.Errorf("STD-I3: %s iteration %d first response: want 200 with the whole 1 MiB body equal, got status %d body length %d equal=%v",
					mode, i, m.StatusCode, len(m.Body), bytes.Equal(m.Body, body))
			}
			if !pipelined {
				// Let the unsolicited bytes reach the proxy before the next request.
				time.Sleep(50 * time.Millisecond)
				if _, err := io.WriteString(conn, reqTwo); err != nil {
					_ = conn.Close()
					if isNetTimeout(err) {
						return fmt.Errorf("STD-I3: %s iteration %d second request write timed out: %w", mode, i, err)
					}
					continue // the proxy closed the client connection
				}
			}
			m, err = ReadResponse(br, false)
			if err != nil {
				_ = conn.Close()
				if isNetTimeout(err) {
					return fmt.Errorf("STD-I3: %s iteration %d second request got no answer: %w", mode, i, err)
				}
				continue // the proxy closed the client connection
			}
			if strings.Contains(string(m.Body), "POISON") {
				_ = conn.Close()
				if allowed > 0 {
					allowed--
					continue
				}
				return fmt.Errorf("STD-I3: %s iteration %d second request answered with unsolicited bytes: status %d body %q; want its own response, a 502 or a close",
					mode, i, m.StatusCode, string(m.Body))
			}
			if m.StatusCode == 502 || (m.StatusCode == 200 && string(m.Body) == "second") {
				_ = conn.Close()
				continue
			}
			_ = conn.Close()
			return fmt.Errorf("STD-I3: %s iteration %d second request: want its own 200 second response, a 502 or a close, got %d %q",
				mode, i, m.StatusCode, string(m.Body))
		}
	}
	return nil
}

func runLimits4AfterClientPause(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	type routeResult struct {
		direct bool
		err    error
	}
	results := make(chan routeResult, 2)
	for _, direct := range []bool{false, true} {
		go func(direct bool) {
			results <- routeResult{direct: direct, err: limits4PauseRoute(ctx, cc, k, direct)}
		}(direct)
	}
	var failures []error
	for range 2 {
		r := <-results
		if r.err != nil {
			route := "upstream route"
			if r.direct {
				route = "direct route"
			}
			failures = append(failures, fmt.Errorf("%s: %w", route, r.err))
		}
	}
	return errors.Join(failures...)
}

func limits4PauseRoute(ctx context.Context, cc *CaseContext, k *env.KDC, direct bool) error {
	const totalLength = 4 << 20
	body := fastPattern(1<<20, 19)
	head := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", totalLength)
	full := append([]byte(head), body...)
	serverDone := make(chan error, 1)
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(12 * time.Second))
		if _, err := ReadRequest(bufio.NewReader(c), false); err != nil {
			serverDone <- fmt.Errorf("read request: %w", err)
			return
		}
		if err := writeAllConn(c, full); err != nil {
			// A write error means the proxy closed the server connection, which is required.
			serverDone <- nil
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		one := make([]byte, 1)
		n, rerr := c.Read(one)
		switch {
		case n > 0:
			serverDone <- fmt.Errorf("proxy sent unexpected bytes %q on the server connection after the response", string(one[:n]))
		case rerr == nil:
			serverDone <- errors.New("server read returned no data and no error")
		case isNetTimeout(rerr):
			serverDone <- errors.New("proxy kept the server connection open after the response timeout")
		default:
			serverDone <- nil
		}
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
		return fmt.Errorf("FEAT-LIMITS-4: stalled response write request: %w", err)
	}
	// Read nothing for 2 s; the server is already silent after 1 MiB.
	time.Sleep(2 * time.Second)
	raw, rerr := readRawUntilClose(conn, 4*time.Second)
	if rerr != nil {
		return fmt.Errorf("FEAT-LIMITS-4: client paused 2 s, then the proxy did not end the client connection within 4 s of reading again: %w", rerr)
	}
	if len(raw) == 0 {
		return errors.New("FEAT-LIMITS-4: connection closed without any response bytes; want the relayed response head and a correct body prefix")
	}
	headEnd := bytes.Index(raw, []byte("\r\n\r\n"))
	if headEnd < 0 {
		return fmt.Errorf("FEAT-LIMITS-4: bytes that arrived were not a response head and body prefix: %d bytes %q", len(raw), tailBytes(raw, 64))
	}
	code, fields, err := parseRawResponseHead(raw[:headEnd+4])
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-4: response head from the proxy: %w", err)
	}
	if code != 200 {
		return fmt.Errorf("FEAT-LIMITS-4: response status before timeout: want 200, got %d", code)
	}
	cl := rawHeaderValues(fields, "Content-Length")
	if len(cl) != 1 || strings.TrimSpace(cl[0]) != strconv.Itoa(totalLength) {
		return fmt.Errorf("FEAT-LIMITS-4: response Content-Length: want one field %d, got %q", totalLength, cl)
	}
	gotBody := raw[headEnd+4:]
	if len(gotBody) > len(body) {
		return fmt.Errorf("FEAT-LIMITS-4: body prefix has %d bytes, more than the 1 MiB the server sent", len(gotBody))
	}
	if !bytes.Equal(gotBody, body[:len(gotBody)]) {
		return fmt.Errorf("FEAT-LIMITS-4: body bytes that arrived are not a correct prefix of the 1 MiB body (%d bytes)", len(gotBody))
	}
	select {
	case err := <-serverDone:
		if err != nil {
			return fmt.Errorf("FEAT-LIMITS-4: %w", err)
		}
	case <-time.After(3 * time.Second):
		return errors.New("FEAT-LIMITS-4: proxy did not close the server connection")
	}
	return nil
}

func tailBytes(b []byte, n int) string {
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}

func runTunnel1EarlyPayload(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	type variant struct {
		direct bool
		early  bool
	}
	var variants []variant
	for _, direct := range []bool{false, true} {
		for _, early := range []bool{false, true} {
			variants = append(variants, variant{direct: direct, early: early})
		}
	}
	type result struct {
		v   variant
		err error
	}
	results := make(chan result, len(variants))
	for _, v := range variants {
		go func(v variant) {
			results <- result{v: v, err: tunnelEarlyVariant(ctx, cc, k, v.direct, v.early)}
		}(v)
	}
	var failures []error
	for range variants {
		r := <-results
		if r.err != nil {
			route, mode := "upstream route", "without early payload"
			if r.v.direct {
				route = "direct route"
			}
			if r.v.early {
				mode = "with early payload"
			}
			failures = append(failures, fmt.Errorf("%s/%s: %w", route, mode, r.err))
		}
	}
	return errors.Join(failures...)
}

func tunnelEarlyVariant(ctx context.Context, cc *CaseContext, k *env.KDC, direct, early bool) error {
	earlyBytes := []byte("EARLY-PAYLOAD-0123456789")
	later := fastPattern(64<<10, 23)
	var expected []byte
	if early {
		expected = append(expected, earlyBytes...)
	}
	expected = append(expected, later...)
	var periodic []byte
	for i := 0; i < 15; i++ {
		periodic = append(periodic, fmt.Sprintf("D%03d", i)...)
	}
	serverDone := make(chan error, 1)
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(12 * time.Second))
		var r io.Reader = c
		if !direct {
			br := bufio.NewReader(c)
			if _, err := ReadRequest(br, false); err != nil {
				serverDone <- fmt.Errorf("read CONNECT request: %w", err)
				return
			}
			if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				serverDone <- fmt.Errorf("write 200 to CONNECT: %w", err)
				return
			}
			r = br
		}
		writerDone := make(chan error, 1)
		go func() {
			for i := 0; i < 15; i++ {
				if err := writeAllConn(c, periodic[i*4:(i+1)*4]); err != nil {
					writerDone <- err
					return
				}
				time.Sleep(200 * time.Millisecond)
			}
			writerDone <- nil
		}()
		got := make([]byte, len(expected))
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(r, got); err != nil {
			serverDone <- fmt.Errorf("tunnel server did not receive all %d bytes: %w", len(expected), err)
			return
		}
		if !bytes.Equal(got, expected) {
			serverDone <- fmt.Errorf("tunnel server received different bytes: want prefix %q and later 64 KiB pattern, got %d bytes",
				string(expected[:min(len(expected), 28)]), len(got))
			return
		}
		if err := <-writerDone; err != nil {
			serverDone <- fmt.Errorf("periodic tunnel write: %w", err)
			return
		}
		_ = c.SetWriteDeadline(time.Now().Add(4 * time.Second))
		if _, err := c.Write([]byte("ACK!")); err != nil {
			serverDone <- fmt.Errorf("write acknowledgment after receiving all bytes: %w", err)
			return
		}
		serverDone <- nil
	})
	if err != nil {
		return err
	}
	defer stop()
	p, err := startRouteProxy(ctx, cc, k, direct, addr, "-connect-ports", "*", "-idle-timeout", "1s")
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	target := "example.com:443"
	if direct {
		target = addr
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	write := []byte(req)
	if early {
		write = append(write, earlyBytes...)
	}
	if _, err := conn.Write(write); err != nil {
		return fmt.Errorf("FEAT-TUNNEL-1.wire: write CONNECT%s: %w", map[bool]string{true: " with early payload", false: ""}[early], err)
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, true)
	if err != nil {
		return fmt.Errorf("FEAT-TUNNEL-1.wire: read CONNECT response: %w", err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("FEAT-TUNNEL-1.wire: CONNECT response: want 200, got %d", resp.StatusCode)
	}
	down := make([]byte, len(periodic))
	_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
	if _, err := io.ReadFull(br, down); err != nil {
		return fmt.Errorf("FEAT-TUNNEL-1.wire: while client sent nothing, got only %d of %d server bytes over 3 s: %w", len(down), len(periodic), err)
	}
	if !bytes.Equal(down, periodic) {
		return fmt.Errorf("FEAT-TUNNEL-1.wire: server progress bytes: want %q, got %q", string(periodic), string(down))
	}
	// The server sends on a 200 ms cadence; the last write lands at 2.8 s.
	time.Sleep(300 * time.Millisecond)
	_ = conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
	if err := writeAllConn(conn, later); err != nil {
		return fmt.Errorf("FEAT-TUNNEL-1.wire: write 64 KiB after 3 s: %w", err)
	}
	ack := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(br, ack); err != nil {
		return fmt.Errorf("FEAT-TUNNEL-1.wire: tunnel did not stay open for the final reply: %w", err)
	}
	if string(ack) != "ACK!" {
		return fmt.Errorf("FEAT-TUNNEL-1.wire: final tunnel reply: want %q, got %q", "ACK!", string(ack))
	}
	select {
	case err := <-serverDone:
		if err != nil {
			return fmt.Errorf("FEAT-TUNNEL-1.wire: %w", err)
		}
	case <-time.After(3 * time.Second):
		return errors.New("FEAT-TUNNEL-1.wire: tunnel server did not finish")
	}
	return nil
}

func startLowFDProxyIn(ctx context.Context, cc *CaseContext, k *env.KDC, upstream string, limit int, flags ...string) (*capturedProxy, error) {
	port, err := env.FreePort()
	if err != nil {
		return nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	proxyArgs := []string{
		"-addr", addr, "-proxy", upstream,
		"-config", k.Krb5Conf, "-user", k.User, "-realm", k.Realm,
		"-password-file", k.PasswordFile, "-spn", k.SPN,
	}
	proxyArgs = append(proxyArgs, flags...)
	args := append([]string{"-c", `lim="$1"; shift; ulimit -n "$lim"; exec "$@"`, "sh", strconv.Itoa(limit), cc.Bin}, proxyArgs...)
	return spawnCapturedProxy(ctx, "/bin/sh", args, cc.BaseEnv, addr)
}

func procFDLimit(pid int) (int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		rest, ok := strings.CutPrefix(line, "Max open files")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			return 0, errors.New("Max open files line has no value")
		}
		n, err := strconv.Atoi(fields[0])
		if err != nil {
			return 0, fmt.Errorf("Max open files value %q: %w", fields[0], err)
		}
		return n, nil
	}
	return 0, errors.New("Max open files not found in /proc limits")
}

func countFDs(pid int) (int, error) {
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return 0, err
	}
	return len(entries), nil
}

func procChildren() map[int][]int {
	out := make(map[int][]int)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			rest, ok := strings.CutPrefix(line, "PPid:")
			if !ok {
				continue
			}
			ppid, err := strconv.Atoi(strings.TrimSpace(rest))
			if err == nil && ppid > 0 {
				out[ppid] = append(out[ppid], pid)
			}
			break
		}
	}
	return out
}

func findProxyPID(ctx context.Context, root int, bin string) (int, error) {
	abs, err := filepath.Abs(bin)
	if err != nil {
		return 0, err
	}
	binInfo, err := os.Stat(abs)
	if err != nil {
		return 0, err
	}
	match := func(pid int) bool {
		exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil {
			return false
		}
		exe = strings.TrimSuffix(exe, " (deleted)")
		info, err := os.Stat(exe)
		if err != nil {
			return false
		}
		return os.SameFile(binInfo, info)
	}
	deadline := time.Now().Add(4 * time.Second)
	for {
		if match(root) {
			return root, nil
		}
		children := procChildren()
		queue := []int{root}
		seen := map[int]bool{root: true}
		for len(queue) > 0 {
			pid := queue[0]
			queue = queue[1:]
			for _, child := range children[pid] {
				if seen[child] {
					continue
				}
				seen[child] = true
				if match(child) {
					return child, nil
				}
				queue = append(queue, child)
			}
		}
		// Also try the scope cgroup of root, in case systemd reparented the child.
		if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", root)); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				_, path, ok := strings.Cut(line, "::")
				if !ok {
					continue
				}
				procs, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", strings.TrimSpace(path), "cgroup.procs"))
				if err != nil {
					continue
				}
				for _, field := range strings.Fields(string(procs)) {
					pid, err := strconv.Atoi(field)
					if err == nil && match(pid) {
						return pid, nil
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("could not find process running %s below pid %d", bin, root)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

const limits6Slack = 32

func runLimits6NoDescriptors(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var failures []error
	for _, direct := range []bool{false, true} {
		route := "upstream route"
		if direct {
			route = "direct route"
		}
		if err := limits6Route(ctx, cc, k, direct); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", route, err))
		}
	}
	return errors.Join(failures...)
}

func limits6Route(ctx context.Context, cc *CaseContext, k *env.KDC, direct bool) error {
	flags := []string{"-connect-ports", "*", "-read-timeout", "30s"}
	if direct {
		flags = append(flags, "-noproxy", "*")
	}
	// Measure the descriptors used at rest, then give every proxy the same
	// amount of headroom rather than the same numeric limit.
	probe, err := startLowFDProxyIn(ctx, cc, k, "127.0.0.1:1", 256, flags...)
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-6: start rest probe: %w", err)
	}
	probePID, err := findProxyPID(ctx, probe.cmd.Process.Pid, cc.Bin)
	if err != nil {
		probe.stop()
		return fmt.Errorf("FEAT-LIMITS-6: find rest probe pid: %w", err)
	}
	if soft, err := procFDLimit(probePID); err != nil || soft != 256 {
		probe.stop()
		return fmt.Errorf("FEAT-LIMITS-6: rest probe soft fd limit: got %d (err %v), want 256", soft, err)
	}
	time.Sleep(50 * time.Millisecond)
	rest, err := countFDs(probePID)
	probe.stop()
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-6: count rest descriptors: %w", err)
	}
	limit := rest + limits6Slack

	clientPayload := fastPattern(4<<20, 11)
	serverPayload := fastPattern(4<<20, 41)
	wantClientHash := sha256.Sum256(clientPayload)
	wantServerHash := sha256.Sum256(serverPayload)

	startTunnels := make(chan struct{})
	releasePlain := make(chan struct{})
	done := make(chan struct{})
	var startOnce, plainOnce sync.Once
	stopTunnels := func() { startOnce.Do(func() { close(startTunnels) }) }
	stopPlain := func() { plainOnce.Do(func() { close(releasePlain) }) }

	tunnelResults := make(chan error, 8)
	plainResults := make(chan error, 2)

	waitStart := func() bool {
		select {
		case <-startTunnels:
			return true
		case <-done:
			return false
		}
	}
	waitPlain := func() bool {
		select {
		case <-releasePlain:
			return true
		case <-done:
			return false
		}
	}
	runTunnelExchange := func(c net.Conn, r io.Reader) {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		sendErr := make(chan error, 1)
		go func() { sendErr <- writeAllConn(c, serverPayload) }()
		h := sha256.New()
		n, rerr := io.CopyN(h, r, int64(len(clientPayload)))
		if rerr != nil || n != int64(len(clientPayload)) {
			_ = c.Close()
			<-sendErr
			tunnelResults <- fmt.Errorf("server received %d of %d client bytes: %w", n, len(clientPayload), rerr)
			return
		}
		var got [32]byte
		copy(got[:], h.Sum(nil))
		if got != wantClientHash {
			_ = c.Close()
			<-sendErr
			tunnelResults <- errors.New("server received a different client payload hash")
			return
		}
		if err := <-sendErr; err != nil {
			tunnelResults <- fmt.Errorf("server writing 4 MiB toward client: %w", err)
			return
		}
		tunnelResults <- nil
	}
	runPlainResponse := func(c net.Conn) {
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 4194304\r\n\r\n"); err != nil {
			plainResults <- fmt.Errorf("write plain response head: %w", err)
			return
		}
		if !waitPlain() {
			plainResults <- nil
			return
		}
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := writeAllConn(c, serverPayload); err != nil {
			plainResults <- fmt.Errorf("write plain response body: %w", err)
			return
		}
		plainResults <- nil
	}

	var tunnelTargetAddr, plainTargetAddr, mixedAddr, idleTargetAddr string
	var stopTunnel, stopPlainTarget, stopMixed, stopIdle func()
	if direct {
		tunnelTargetAddr, stopTunnel, err = startRawTarget(func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(12 * time.Second))
			if !waitStart() {
				return
			}
			runTunnelExchange(c, c)
		})
		if err != nil {
			return err
		}
		defer stopTunnel()
		plainTargetAddr, stopPlainTarget, err = startRawTarget(func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(12 * time.Second))
			if _, err := ReadRequest(bufio.NewReader(c), false); err != nil {
				plainResults <- fmt.Errorf("read plain request: %w", err)
				return
			}
			runPlainResponse(c)
		})
		if err != nil {
			return err
		}
		defer stopPlainTarget()
	} else {
		mixedAddr, stopMixed, err = startRawTarget(func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(12 * time.Second))
			br := bufio.NewReader(c)
			req, err := ReadRequest(br, false)
			if err != nil {
				tunnelResults <- fmt.Errorf("read upstream request: %w", err)
				return
			}
			if req.Method == "CONNECT" {
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					tunnelResults <- fmt.Errorf("write CONNECT 200: %w", err)
					return
				}
				if strings.Contains(req.Target, "idle.example.com") {
					_ = c.SetDeadline(time.Time{})
					buf := make([]byte, 1024)
					for {
						if _, err := br.Read(buf); err != nil {
							return
						}
					}
				}
				if !waitStart() {
					return
				}
				runTunnelExchange(c, br)
				return
			}
			runPlainResponse(c)
		})
		if err != nil {
			return err
		}
		defer stopMixed()
	}
	idleHolds := !direct
	idleTargetAddr, stopIdle, err = startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		var r io.Reader = c
		if idleHolds {
			br := bufio.NewReader(c)
			if _, err := ReadRequest(br, false); err != nil {
				return
			}
			if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				return
			}
			r = br
		}
		_ = c.SetDeadline(time.Time{})
		buf := make([]byte, 1024)
		for {
			if _, err := r.Read(buf); err != nil {
				return
			}
		}
	})
	if err != nil {
		return err
	}
	defer stopIdle()
	// Registered after the target stops so it runs first and unblocks them.
	defer close(done)

	upstream := "127.0.0.1:1"
	if !direct {
		upstream = mixedAddr
	}
	cp, err := startLowFDProxyIn(ctx, cc, k, upstream, limit, flags...)
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-6: start proxy with ulimit -n %d: %w", limit, err)
	}
	defer cp.stop()
	proxyPID, err := findProxyPID(ctx, cp.cmd.Process.Pid, cc.Bin)
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-6: find proxy pid: %w", err)
	}
	if soft, err := procFDLimit(proxyPID); err != nil || soft != limit {
		return fmt.Errorf("FEAT-LIMITS-6: proxy soft fd limit: got %d (err %v), want %d", soft, err, limit)
	}

	type tunnelClient struct {
		conn net.Conn
		br   *bufio.Reader
	}
	var tunnels []tunnelClient
	defer func() {
		for _, t := range tunnels {
			_ = t.conn.Close()
		}
	}()
	for i := 0; i < 3; i++ {
		conn, err := net.DialTimeout("tcp", cp.Addr, 5*time.Second)
		if err != nil {
			return fmt.Errorf("FEAT-LIMITS-6: establish tunnel %d: %w", i+1, err)
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		target := "example.com:443"
		if direct {
			target = tunnelTargetAddr
		}
		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if _, err := io.WriteString(conn, req); err != nil {
			_ = conn.Close()
			return fmt.Errorf("FEAT-LIMITS-6: tunnel %d write CONNECT: %w", i+1, err)
		}
		br := bufio.NewReader(conn)
		resp, err := ReadResponse(br, true)
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("FEAT-LIMITS-6: tunnel %d CONNECT response: %w", i+1, err)
		}
		if resp.StatusCode != 200 {
			_ = conn.Close()
			return fmt.Errorf("FEAT-LIMITS-6: tunnel %d CONNECT status want 200, got %d", i+1, resp.StatusCode)
		}
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		tunnels = append(tunnels, tunnelClient{conn: conn, br: br})
	}

	plainConn, err := net.DialTimeout("tcp", cp.Addr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-6: establish plain response: %w", err)
	}
	defer plainConn.Close()
	_ = plainConn.SetDeadline(time.Now().Add(20 * time.Second))
	plainHost := "example.com"
	if direct {
		plainHost = plainTargetAddr
	}
	if _, err := io.WriteString(plainConn, fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", plainHost, plainHost)); err != nil {
		return fmt.Errorf("FEAT-LIMITS-6: plain request write: %w", err)
	}
	plainBR := bufio.NewReader(plainConn)
	plainHead, err := readHeadBytes(plainBR)
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-6: plain response head: %w", err)
	}
	statusLine, _, _ := strings.Cut(string(plainHead), "\r\n")
	if _, code, _, err := parseStatusLine(statusLine); err != nil || code != 200 {
		return fmt.Errorf("FEAT-LIMITS-6: plain response status: want 200, got %q (%v)", statusLine, err)
	}

	// Open idle tunnels, then idle TCP connections, until the accept loop fails.
	idleTarget := "idle.example.com:443"
	if direct {
		idleTarget = idleTargetAddr
	}
	idleConns, err := exhaustDescriptors(ctx, cp, idleTarget, limit)
	defer func() {
		for _, c := range idleConns {
			_ = c.Close()
		}
	}()
	if err != nil {
		return err
	}
	stopTunnels()
	stopPlain()

	type transferResult struct {
		what string
		err  error
	}
	clientResults := make(chan transferResult, 4)
	for i, t := range tunnels {
		go func(i int, t tunnelClient) {
			_ = t.conn.SetDeadline(time.Now().Add(12 * time.Second))
			sendErr := make(chan error, 1)
			go func() { sendErr <- writeAllConn(t.conn, clientPayload) }()
			h := sha256.New()
			n, rerr := io.CopyN(h, t.br, int64(len(serverPayload)))
			if rerr != nil || n != int64(len(serverPayload)) {
				clientResults <- transferResult{what: fmt.Sprintf("tunnel %d client read", i+1), err: fmt.Errorf("got %d of %d bytes: %w", n, len(serverPayload), rerr)}
				<-sendErr
				return
			}
			var got [32]byte
			copy(got[:], h.Sum(nil))
			if got != wantServerHash {
				clientResults <- transferResult{what: fmt.Sprintf("tunnel %d server hash", i+1), err: errors.New("received bytes do not match the 4 MiB server payload")}
				<-sendErr
				return
			}
			if werr := <-sendErr; werr != nil {
				clientResults <- transferResult{what: fmt.Sprintf("tunnel %d client write", i+1), err: werr}
				return
			}
			clientResults <- transferResult{what: fmt.Sprintf("tunnel %d", i+1)}
		}(i, t)
	}
	go func() {
		_ = plainConn.SetDeadline(time.Now().Add(12 * time.Second))
		h := sha256.New()
		n, err := io.CopyN(h, plainBR, int64(len(serverPayload)))
		if err != nil || n != int64(len(serverPayload)) {
			clientResults <- transferResult{what: "plain response", err: fmt.Errorf("got %d of %d bytes: %w", n, len(serverPayload), err)}
			return
		}
		var got [32]byte
		copy(got[:], h.Sum(nil))
		if got != wantServerHash {
			clientResults <- transferResult{what: "plain response", err: errors.New("received bytes do not match the 4 MiB server payload")}
			return
		}
		clientResults <- transferResult{what: "plain response"}
	}()
	var failures []error
	for range 4 {
		r := <-clientResults
		if r.err != nil {
			failures = append(failures, fmt.Errorf("FEAT-LIMITS-6: %s: %w", r.what, r.err))
		}
	}
	for i := 0; i < 3; i++ {
		select {
		case err := <-tunnelResults:
			if err != nil {
				failures = append(failures, fmt.Errorf("FEAT-LIMITS-6: tunnel server: %w", err))
			}
		case <-time.After(5 * time.Second):
			failures = append(failures, fmt.Errorf("FEAT-LIMITS-6: only %d of 3 tunnel servers completed", i))
			i = 3
		}
	}
	select {
	case err := <-plainResults:
		if err != nil {
			failures = append(failures, fmt.Errorf("FEAT-LIMITS-6: plain response server: %w", err))
		}
	case <-time.After(5 * time.Second):
		failures = append(failures, errors.New("FEAT-LIMITS-6: plain response server did not complete"))
	}
	return errors.Join(failures...)
}

func readHeadBytes(br *bufio.Reader) ([]byte, error) {
	var out []byte
	for {
		line, err := readLineLimited(br, 1<<20)
		if err != nil {
			return out, err
		}
		out = append(out, line...)
		out = append(out, '\r', '\n')
		if line == "" {
			return out, nil
		}
	}
}

func exhaustDescriptors(ctx context.Context, cp *capturedProxy, target string, limit int) ([]net.Conn, error) {
	var idle []net.Conn
	cleanup := func() {
		for _, c := range idle {
			_ = c.Close()
		}
	}
	hasAcceptError := func() bool {
		return len(logEntriesMatching(cp.stderr.Bytes(), "accept error")) > 0
	}
	waitAccept := func(d time.Duration) bool {
		deadline := time.Now().Add(d)
		for {
			if hasAcceptError() {
				return true
			}
			if time.Now().After(deadline) {
				return false
			}
			select {
			case <-ctx.Done():
				return false
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	for range 64 {
		if hasAcceptError() {
			break
		}
		conn, err := net.DialTimeout("tcp", cp.Addr, time.Second)
		if err != nil {
			break
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if _, err := io.WriteString(conn, req); err != nil {
			_ = conn.Close()
			break
		}
		resp, err := ReadResponse(bufio.NewReader(conn), true)
		if err != nil || resp.StatusCode != 200 {
			_ = conn.Close()
			break // a new connection is not served
		}
		idle = append(idle, conn)
		if waitAccept(20 * time.Millisecond) {
			break
		}
	}
	// Fill any remaining single descriptors with idle accepted connections.
	for range 128 {
		if hasAcceptError() {
			break
		}
		conn, err := net.DialTimeout("tcp", cp.Addr, 500*time.Millisecond)
		if err != nil {
			if waitAccept(500 * time.Millisecond) {
				break
			}
			return idle, fmt.Errorf("FEAT-LIMITS-6: new connection was not served without an `accept error` log (limit %d)", limit)
		}
		idle = append(idle, conn)
		if waitAccept(20 * time.Millisecond) {
			break
		}
	}
	if !hasAcceptError() && !waitAccept(2*time.Second) {
		// Some proxies do not log the accept error; a fresh connection that is
		// not served still shows the descriptors are used up.
		served, err := newConnectionServed(cp.Addr)
		if err != nil || served {
			cleanup()
			if err == nil {
				err = errors.New("the new connection was served")
			}
			return nil, fmt.Errorf("FEAT-LIMITS-6: after opening %d idle connections with ulimit -n %d the proxy neither logged `accept error` nor left a new connection unserved: %w", len(idle), limit, err)
		}
	}
	return idle, nil
}

// newConnectionServed reports whether a fresh client connection gets an answer
// within a short time; false with nil error means it was not served.
func newConnectionServed(addr string) (bool, error) {
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return false, nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := io.WriteString(conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		return false, nil
	}
	buf := make([]byte, 1)
	n, err := conn.Read(buf)
	if n > 0 {
		return true, nil
	}
	if isNetTimeout(err) {
		return false, nil
	}
	if err != nil {
		return false, nil
	}
	return false, errors.New("read returned no data and no error")
}

func runLimits7DescriptorsReturned(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	var failures []error
	for _, direct := range []bool{false, true} {
		route := "upstream route"
		if direct {
			route = "direct route"
		}
		if err := limits7Route(ctx, cc, k, direct); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", route, err))
		}
	}
	return errors.Join(failures...)
}

func waitFDCalm(ctx context.Context, pid int, limit time.Duration) (int, error) {
	deadline := time.Now().Add(limit)
	last := -1
	stableSince := time.Now()
	for {
		n, err := countFDs(pid)
		if err != nil {
			return 0, fmt.Errorf("count /proc/%d/fd: %w", pid, err)
		}
		now := time.Now()
		if n == last {
			if now.Sub(stableSince) >= 300*time.Millisecond {
				return n, nil
			}
		} else {
			last = n
			stableSince = now
		}
		if now.After(deadline) {
			return last, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func limits7Route(ctx context.Context, cc *CaseContext, k *env.KDC, direct bool) error {
	payload := fastPattern(1<<20, 13)
	upResp := append([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n"), payload...)
	var tunAddr, plainAddr, upAddr string
	var stopTun, stopPlain, stopUp func()
	var err error
	writeBulkTunnel := func(c net.Conn) {
		defer c.Close()
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = writeAllConn(c, payload)
	}
	answerPlain := func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := ReadRequest(bufio.NewReader(c), false); err != nil {
			return
		}
		_ = writeAllConn(c, upResp)
	}
	if direct {
		tunAddr, stopTun, err = startRawTarget(writeBulkTunnel)
		if err != nil {
			return err
		}
		defer stopTun()
		plainAddr, stopPlain, err = startRawTarget(answerPlain)
		if err != nil {
			return err
		}
		defer stopPlain()
	} else {
		upAddr, stopUp, err = startRawTarget(func(c net.Conn) {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(c)
			req, err := ReadRequest(br, false)
			if err != nil {
				_ = c.Close()
				return
			}
			if req.Method == "CONNECT" {
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					_ = c.Close()
					return
				}
				_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_ = writeAllConn(c, payload)
				_ = c.Close()
				return
			}
			_ = writeAllConn(c, upResp)
			_ = c.Close()
		})
		if err != nil {
			return err
		}
		defer stopUp()
	}
	upstream := "127.0.0.1:1"
	flags := []string{"-connect-ports", "*"}
	if direct {
		flags = append(flags, "-noproxy", "*")
	} else {
		upstream = upAddr
	}
	p, err := cc.startProxy(ctx, k, upstream, nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	pid, err := findProxyPID(ctx, p.PID, cc.Bin)
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-7: find proxy pid: %w", err)
	}

	const maxParallel = 20
	runBatch := func(count int, label string) error {
		jobs := make(chan int, count)
		for i := 0; i < count; i++ {
			jobs <- i
		}
		close(jobs)
		var wg sync.WaitGroup
		var firstErr error
		var once sync.Once
		workers := min(maxParallel, count)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				buf := make([]byte, len(payload))
				for idx := range jobs {
					if err := oneTransfer(p.Addr, direct, tunAddr, plainAddr, payload, buf, idx); err != nil {
						once.Do(func() { firstErr = err })
						return
					}
				}
			}()
		}
		wg.Wait()
		if firstErr != nil {
			return fmt.Errorf("%s transfer: %w", label, firstErr)
		}
		return nil
	}

	if err := runBatch(100, "warm-up"); err != nil {
		return fmt.Errorf("FEAT-LIMITS-7: %w", err)
	}
	first, err := waitFDCalm(ctx, pid, 5*time.Second)
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-7: after warm-up: %w", err)
	}
	if err := runBatch(300, "second"); err != nil {
		return fmt.Errorf("FEAT-LIMITS-7: %w", err)
	}
	second, err := waitFDCalm(ctx, pid, 5*time.Second)
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-7: after second batch: %w", err)
	}
	if second-first > 10 {
		return fmt.Errorf("FEAT-LIMITS-7: open descriptors grew from %d after 100 transfers to %d after 300 more (growth %d, want at most 10); connections that end must return their descriptors",
			first, second, second-first)
	}
	return nil
}

func oneTransfer(proxyAddr string, direct bool, tunAddr, plainAddr string, payload, buf []byte, idx int) error {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	kind := idx % 4
	plain := kind == 0 || kind == 2
	cut := kind >= 2
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if plain {
		host := plainAddr
		if !direct {
			host = "example.com"
		}
		req := fmt.Sprintf("GET http://%s/%d HTTP/1.1\r\nHost: %s\r\n\r\n", host, idx, host)
		if _, err := io.WriteString(conn, req); err != nil {
			return fmt.Errorf("plain write request: %w", err)
		}
		br := bufio.NewReader(conn)
		if cut {
			if _, err := io.ReadFull(br, buf[:256<<10]); err != nil {
				return fmt.Errorf("plain cut read: %w", err)
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			return nil
		}
		code, fields, err := readResponseHeadInfo(br)
		if err != nil {
			return fmt.Errorf("plain response head: %w", err)
		}
		if code != 200 {
			return fmt.Errorf("plain response status: want 200, got %d", code)
		}
		n, ok, err := contentLength(fields)
		if err != nil || !ok || n != int64(len(payload)) {
			return fmt.Errorf("plain response Content-Length: want %d, got %d ok=%v err=%v", len(payload), n, ok, err)
		}
		if _, err := io.ReadFull(br, buf); err != nil {
			return fmt.Errorf("plain response body: %w", err)
		}
		if !bytes.Equal(buf, payload) {
			return errors.New("plain response body differs from the 1 MiB pattern")
		}
		return nil
	}
	target := tunAddr
	if !direct {
		target = "example.com:443"
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if _, err := io.WriteString(conn, req); err != nil {
		return fmt.Errorf("tunnel write CONNECT: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, true)
	if err != nil {
		return fmt.Errorf("tunnel CONNECT response: %w", err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("tunnel CONNECT status: want 200, got %d", resp.StatusCode)
	}
	if cut {
		if _, err := io.ReadFull(br, buf[:256<<10]); err != nil {
			return fmt.Errorf("tunnel cut read: %w", err)
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		return nil
	}
	if _, err := io.ReadFull(br, buf); err != nil {
		return fmt.Errorf("tunnel data read: %w", err)
	}
	if !bytes.Equal(buf, payload) {
		return errors.New("tunnel data differs from the 1 MiB pattern")
	}
	return nil
}

func readResponseHeadInfo(br *bufio.Reader) (int, []HeaderField, error) {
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

func init() {
	registerCoded(CodedCase{ID: "i3-unsolicited-after-bulk", Catalogue: "STD-I3", Parallel: true,
		Catches: "uses an unsolicited response behind a 1 MiB body as the answer to the next request, sequential or pipelined", Run: runUnsolicitedAfterBulk})
	registerCoded(CodedCase{ID: "limits-4-after-client-pause", Catalogue: "FEAT-LIMITS-4", Parallel: true,
		Catches: "does not end the response within 4 s after a paused client reads again, keeps the server connection open, or corrupts the body prefix", Run: runLimits4AfterClientPause})
	registerCoded(CodedCase{ID: "tunnel-1-early-payload", Catalogue: "FEAT-TUNNEL-1.wire", Parallel: true,
		Catches: "closes a tunnel that made downstream progress for 3 s or loses early or later payload", Run: runTunnel1EarlyPayload})
	registerCoded(CodedCase{ID: "limits-6-no-descriptors", Catalogue: "FEAT-LIMITS-6", Parallel: true,
		Catches: "fails to carry established tunnel or response bytes after descriptors are exhausted", Run: runLimits6NoDescriptors})
	registerCoded(CodedCase{ID: "limits-7-descriptors-returned", Catalogue: "FEAT-LIMITS-7", Parallel: true,
		Catches: "leaks file descriptors as connections end normally or mid-transfer", Run: runLimits7DescriptorsReturned})
}
