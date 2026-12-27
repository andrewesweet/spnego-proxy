package contract

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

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

// sendQueueBytes returns the bytes the peer kernel has not yet acknowledged.
func sendQueueBytes(c net.Conn) (int, error) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return 0, errors.New("connection does not support TIOCOUTQ")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pending int32
	var ioctlErr error
	if err := raw.Control(func(fd uintptr) {
		_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCOUTQ), uintptr(unsafe.Pointer(&pending)))
		if e != 0 {
			ioctlErr = e
		}
	}); err != nil {
		return 0, err
	}
	if ioctlErr != nil {
		return 0, ioctlErr
	}
	return int(pending), nil
}

func waitSendQueueDrained(c net.Conn, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		pending, err := sendQueueBytes(c)
		if err != nil {
			return fmt.Errorf("query TIOCOUTQ: %w", err)
		}
		if pending == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("TIOCOUTQ stayed at %d bytes after %s", pending, limit)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func runUnsolicitedAfterBulk(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	body := fastPattern(1<<20, 7)
	type routeResult struct {
		direct bool
		err    error
	}
	results := make(chan routeResult, 2)
	for _, direct := range []bool{false, true} {
		go func(direct bool) {
			results <- routeResult{direct: direct, err: unsolicitedBulkRoute(ctx, cc, k, direct, body)}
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

func unsolicitedBulkRoute(ctx context.Context, cc *CaseContext, k *env.KDC, direct bool, body []byte) error {
	ready := make(chan error, 1)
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
			if strings.Contains(req.Target, "/one") {
				if err := writeAllConn(c, first); err != nil {
					ready <- fmt.Errorf("write first response and unsolicited response: %w", err)
					return
				}
				if err := waitSendQueueDrained(c, 2*time.Second); err != nil {
					ready <- fmt.Errorf("wait for the proxy kernel to take the unsolicited bytes: %w", err)
					return
				}
				ready <- nil
				continue
			}
			_ = writeAllConn(c, []byte("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond"))
		}
	}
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

	for i := 1; i <= 20; i++ {
		conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
		if err != nil {
			return fmt.Errorf("STD-I3: iteration %d dial: %w", i, err)
		}
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		br := bufio.NewReader(conn)
		if _, err := io.WriteString(conn, reqOne); err != nil {
			_ = conn.Close()
			return fmt.Errorf("STD-I3: iteration %d write first request: %w", i, err)
		}
		m, err := ReadResponse(br, false)
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("STD-I3: iteration %d first response: %w", i, err)
		}
		if m.StatusCode != 200 || !bytes.Equal(m.Body, body) {
			_ = conn.Close()
			return fmt.Errorf("STD-I3: iteration %d first response: want 200 with the whole 1 MiB body equal, got status %d body length %d equal=%v",
				i, m.StatusCode, len(m.Body), bytes.Equal(m.Body, body))
		}
		var setupErr error
		select {
		case setupErr = <-ready:
		case <-time.After(3 * time.Second):
			_ = conn.Close()
			return fmt.Errorf("STD-I3: iteration %d setup failed: server did not finish writing", i)
		case <-ctx.Done():
			_ = conn.Close()
			return ctx.Err()
		}
		if setupErr != nil {
			_ = conn.Close()
			return fmt.Errorf("STD-I3: iteration %d setup failed: %w", i, setupErr)
		}
		if _, err := io.WriteString(conn, reqTwo); err != nil {
			_ = conn.Close()
			if isNetTimeout(err) {
				return fmt.Errorf("STD-I3: iteration %d second request write timed out: %w", i, err)
			}
			continue // the proxy closed or reset the client connection
		}
		if _, err := br.Peek(1); err != nil {
			_ = conn.Close()
			if isNetTimeout(err) {
				return fmt.Errorf("STD-I3: iteration %d second request got no answer: %w", i, err)
			}
			continue // EOF/RST before any byte of a second response
		}
		m, err = ReadResponse(br, false)
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("STD-I3: iteration %d malformed or cut-off second response: %w", i, err)
		}
		if strings.Contains(string(m.Body), "POISON") {
			_ = conn.Close()
			return fmt.Errorf("STD-I3: iteration %d second request answered with unsolicited bytes: status %d body %q; want its own response, a 502 or a close",
				i, m.StatusCode, string(m.Body))
		}
		if m.StatusCode == 502 || (m.StatusCode == 200 && string(m.Body) == "second") {
			_ = conn.Close()
			continue
		}
		_ = conn.Close()
		return fmt.Errorf("STD-I3: iteration %d second request: want its own 200 second response, a 502 or a close, got %d %q",
			i, m.StatusCode, string(m.Body))
	}
	return nil
}

func runLimits4AfterClientPause(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	body := fastPattern(limits4BodyLen, 19)
	type routeResult struct {
		direct bool
		err    error
	}
	results := make(chan routeResult, 2)
	for _, direct := range []bool{false, true} {
		go func(direct bool) {
			results <- routeResult{direct: direct, err: limits4PauseRoute(ctx, cc, k, direct, body)}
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

const (
	limits4BodyLen    = 64 << 20
	limits4TotalLen   = 128 << 20
	limits4BlockLimit = 300 * time.Millisecond
	limits4CloseBound = 3 * time.Second // 1 s response timeout + 2 s pause
)

type limits4Setup struct {
	blockedAt time.Time
	written   int64
	err       error
}

type limits4ServerClose struct {
	closedAt time.Time
	err      error
}

func decodeChunkedPrefix(raw []byte) ([]byte, error) {
	var out []byte
	rest := raw
	for len(rest) > 0 {
		i := bytes.Index(rest, []byte("\r\n"))
		if i < 0 {
			s := strings.TrimSpace(string(rest))
			if s == "" {
				return out, nil
			}
			if _, err := strconv.ParseUint(s, 16, 64); err != nil {
				return out, fmt.Errorf("truncated chunk size line %q", s)
			}
			return out, nil
		}
		line := string(rest[:i])
		rest = rest[i+2:]
		sizePart := line
		if j := strings.IndexByte(sizePart, ';'); j >= 0 {
			sizePart = sizePart[:j]
		}
		n, err := strconv.ParseInt(strings.TrimSpace(sizePart), 16, 64)
		if err != nil || n < 0 {
			return out, fmt.Errorf("bad chunk size %q", line)
		}
		if n == 0 {
			return out, nil
		}
		if int64(len(rest)) < n {
			out = append(out, rest...)
			return out, nil
		}
		out = append(out, rest[:n]...)
		rest = rest[n:]
		if len(rest) == 0 {
			return out, nil
		}
		if len(rest) == 1 && rest[0] == '\r' {
			return out, nil
		}
		if len(rest) < 2 || rest[0] != '\r' || rest[1] != '\n' {
			return out, errors.New("chunk is not followed by CRLF")
		}
		rest = rest[2:]
	}
	return out, nil
}

func readRawUntilCloseTracked(conn net.Conn, initial, afterByte time.Duration) (raw []byte, lastByte, closed time.Time, err error) {
	_ = conn.SetReadDeadline(time.Now().Add(initial))
	buf := make([]byte, 32<<10)
	for {
		n, rerr := conn.Read(buf)
		if n > 0 {
			raw = append(raw, buf[:n]...)
			lastByte = time.Now()
			_ = conn.SetReadDeadline(lastByte.Add(afterByte))
		}
		if rerr == nil {
			continue
		}
		if isNetTimeout(rerr) {
			return raw, lastByte, time.Time{}, fmt.Errorf("connection stayed open %s after the last byte", afterByte)
		}
		closed = time.Now()
		return raw, lastByte, closed, nil
	}
}

func limits4PauseRoute(ctx context.Context, cc *CaseContext, k *env.KDC, direct bool, body []byte) error {
	setupCh := make(chan limits4Setup, 1)
	serverDone := make(chan limits4ServerClose, 1)
	addr, stop, err := startRawTarget(func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := ReadRequest(bufio.NewReader(c), false); err != nil {
			setupCh <- limits4Setup{err: fmt.Errorf("read request: %w", err)}
			return
		}
		head := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", limits4TotalLen)
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if err := writeAllConn(c, []byte(head)); err != nil {
			setupCh <- limits4Setup{err: fmt.Errorf("write response head: %w", err)}
			return
		}
		written := 0
		blocked := false
		var blockedAt time.Time
		for written < len(body) {
			end := min(written+(64<<10), len(body))
			_ = c.SetWriteDeadline(time.Now().Add(limits4BlockLimit))
			start := time.Now()
			n, werr := c.Write(body[written:end])
			written += n
			elapsed := time.Since(start)
			if werr == nil {
				if elapsed >= limits4BlockLimit {
					blocked = true
					blockedAt = time.Now()
					break
				}
				continue
			}
			if isNetTimeout(werr) {
				blocked = true
				blockedAt = time.Now()
				break
			}
			setupCh <- limits4Setup{written: int64(written), err: fmt.Errorf("write response body after %d bytes: %w", written, werr)}
			return
		}
		if !blocked {
			setupCh <- limits4Setup{written: int64(written), err: fmt.Errorf("setup failed: server wrote the whole %d byte body without blocking for %s", len(body), limits4BlockLimit)}
			return
		}
		setupCh <- limits4Setup{blockedAt: blockedAt, written: int64(written)}
		_ = c.SetWriteDeadline(time.Time{})
		_ = c.SetReadDeadline(time.Now().Add(7 * time.Second))
		buf := make([]byte, 64)
		n, rerr := c.Read(buf)
		switch {
		case n > 0:
			serverDone <- limits4ServerClose{err: fmt.Errorf("proxy sent unexpected bytes %q on the server connection after the response", string(buf[:n]))}
		case rerr == nil:
			serverDone <- limits4ServerClose{err: errors.New("server read returned no data and no error")}
		case isNetTimeout(rerr):
			serverDone <- limits4ServerClose{err: errors.New("proxy kept the server connection open after the response timeout")}
		default:
			serverDone <- limits4ServerClose{closedAt: time.Now()}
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
	var setup limits4Setup
	select {
	case setup = <-setupCh:
	case <-time.After(10 * time.Second):
		return errors.New("FEAT-LIMITS-4: setup failed: server did not report a blocked write within 10 s")
	case <-ctx.Done():
		return ctx.Err()
	}
	if setup.err != nil {
		return fmt.Errorf("FEAT-LIMITS-4: %w", setup.err)
	}
	if wait := time.Until(setup.blockedAt.Add(2 * time.Second)); wait > 0 {
		time.Sleep(wait)
	}
	raw, lastByte, clientClosed, rerr := readRawUntilCloseTracked(conn, 4*time.Second, limits4CloseBound+200*time.Millisecond)
	if rerr != nil {
		return fmt.Errorf("FEAT-LIMITS-4: client connection after the 2 s pause: %w", rerr)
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
	var gotBody []byte
	if hasChunkedHeader(fields) {
		gotBody, err = decodeChunkedPrefix(raw[headEnd+4:])
		if err != nil {
			return fmt.Errorf("FEAT-LIMITS-4: chunked body prefix: %w", err)
		}
	} else {
		cl := rawHeaderValues(fields, "Content-Length")
		if len(cl) != 1 || strings.TrimSpace(cl[0]) != strconv.Itoa(limits4TotalLen) {
			return fmt.Errorf("FEAT-LIMITS-4: response Content-Length: want one field %d, got %q", limits4TotalLen, cl)
		}
		gotBody = raw[headEnd+4:]
	}
	if len(gotBody) < 64<<10 {
		return fmt.Errorf("FEAT-LIMITS-4: body prefix has %d bytes, want at least 64 KiB", len(gotBody))
	}
	if len(gotBody) > len(body) {
		return fmt.Errorf("FEAT-LIMITS-4: body prefix has %d bytes, more than the %d byte body the server wrote", len(gotBody), len(body))
	}
	if !bytes.Equal(gotBody, body[:len(gotBody)]) {
		return fmt.Errorf("FEAT-LIMITS-4: body bytes that arrived are not a correct prefix of the server body (%d bytes)", len(gotBody))
	}
	if clientClosed.Sub(lastByte) > limits4CloseBound {
		return fmt.Errorf("FEAT-LIMITS-4: client connection closed %s after the last byte, want at most %s",
			clientClosed.Sub(lastByte).Round(time.Millisecond), limits4CloseBound)
	}
	select {
	case res := <-serverDone:
		if res.err != nil {
			return fmt.Errorf("FEAT-LIMITS-4: %w", res.err)
		}
		if res.closedAt.Sub(lastByte) > limits4CloseBound {
			return fmt.Errorf("FEAT-LIMITS-4: server connection closed %s after the client read the last byte, want at most %s",
				res.closedAt.Sub(lastByte).Round(time.Millisecond), limits4CloseBound)
		}
	case <-time.After(9 * time.Second):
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

const (
	tunnelEarlyMarker   = "EARLY-CONFIRMED!"
	tunnelEarlyGapLimit = 700 * time.Millisecond
	tunnelEarlyAttempts = 4 // one try and up to three repeats
)

var errTunnelScheduleInvalid = errors.New("tunnel schedule invalid")

func tunnelEarlyVariant(ctx context.Context, cc *CaseContext, k *env.KDC, direct, early bool) error {
	var last error
	for attempt := 1; attempt <= tunnelEarlyAttempts; attempt++ {
		err := tunnelEarlyAttempt(ctx, cc, k, direct, early)
		if err == nil {
			return nil
		}
		if !errors.Is(err, errTunnelScheduleInvalid) {
			return err
		}
		last = err
	}
	return fmt.Errorf("setup failed: tunnel schedule invalid after %d attempts: %w", tunnelEarlyAttempts, last)
}

func tunnelEarlyAttempt(ctx context.Context, cc *CaseContext, k *env.KDC, direct, early bool) error {
	earlyBytes := []byte("EARLY-PAYLOAD-0123456789")
	marker := []byte(tunnelEarlyMarker)
	later := fastPattern(64<<10, 23)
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
		if early {
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			gotEarly := make([]byte, len(earlyBytes))
			if _, err := io.ReadFull(r, gotEarly); err != nil {
				serverDone <- fmt.Errorf("early payload did not arrive before the later data: %w", err)
				return
			}
			if !bytes.Equal(gotEarly, earlyBytes) {
				serverDone <- fmt.Errorf("early payload bytes: want %q, got %q", string(earlyBytes), string(gotEarly))
				return
			}
			if err := writeAllConn(c, marker); err != nil {
				serverDone <- fmt.Errorf("write early payload confirmation marker: %w", err)
				return
			}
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
		got := make([]byte, len(later))
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(r, got); err != nil {
			serverDone <- fmt.Errorf("tunnel server did not receive all %d later bytes: %w", len(later), err)
			return
		}
		if !bytes.Equal(got, later) {
			serverDone <- fmt.Errorf("tunnel server received different later bytes (%d bytes)", len(got))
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
	var lastRead time.Time
	var maxGap time.Duration
	readTimed := func(dst []byte, phase string) error {
		for i := range dst {
			_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
			b, err := br.ReadByte()
			if err != nil {
				return fmt.Errorf("%s after %d bytes: %w", phase, i, err)
			}
			now := time.Now()
			if !lastRead.IsZero() {
				if gap := now.Sub(lastRead); gap > maxGap {
					maxGap = gap
				}
			}
			lastRead = now
			dst[i] = b
		}
		return nil
	}
	if early {
		gotMarker := make([]byte, len(marker))
		_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		if _, err := io.ReadFull(br, gotMarker); err != nil {
			return fmt.Errorf("FEAT-TUNNEL-1.wire: early payload was not confirmed by the server marker before the 64 KiB: %w", err)
		}
		if !bytes.Equal(gotMarker, marker) {
			return fmt.Errorf("FEAT-TUNNEL-1.wire: early payload marker: want %q, got %q", string(marker), string(gotMarker))
		}
		lastRead = time.Now()
	}
	down := make([]byte, len(periodic))
	if err := readTimed(down, "while client sent nothing, server progress bytes"); err != nil {
		return fmt.Errorf("FEAT-TUNNEL-1.wire: %w", err)
	}
	if !bytes.Equal(down, periodic) {
		return fmt.Errorf("FEAT-TUNNEL-1.wire: server progress bytes: want %q, got %q", string(periodic), string(down))
	}
	if maxGap > tunnelEarlyGapLimit {
		return fmt.Errorf("%w: largest gap between tunnel bytes while client silent was %s (limit %s)",
			errTunnelScheduleInvalid, maxGap.Round(time.Millisecond), tunnelEarlyGapLimit)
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

const (
	limits6TunnelCount = 3
	limits6PayloadLen  = 4 << 20
	limits6MaxIdle     = 200
)

func seededPayload(n int, seed int64) []byte {
	out := make([]byte, n)
	rng := rand.New(rand.NewSource(seed))
	_, _ = rng.Read(out)
	return out
}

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

type probeClass int

const (
	probeUnknown probeClass = iota
	probeServedNormally
	probeErrorStatus
	probeNotServed
)

type probeOutcome struct {
	class  probeClass
	detail string
}

func (p probeOutcome) label() string {
	switch p.class {
	case probeServedNormally:
		return "served normally"
	case probeErrorStatus:
		return "answered with an error status"
	case probeNotServed:
		return "not served"
	default:
		return "unknown"
	}
}

func probeNewConnection(addr, target string, timeout time.Duration) probeOutcome {
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return probeOutcome{class: probeNotServed, detail: fmt.Sprintf("dial: %v", err)}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if _, err := io.WriteString(conn, req); err != nil {
		return probeOutcome{class: probeNotServed, detail: fmt.Sprintf("write: %v", err)}
	}
	resp, err := ReadResponse(bufio.NewReader(conn), true)
	if err != nil {
		return probeOutcome{class: probeNotServed, detail: fmt.Sprintf("no response: %v", err)}
	}
	if resp.StatusCode == 200 {
		return probeOutcome{class: probeServedNormally, detail: "status 200"}
	}
	if resp.StatusCode >= 400 {
		return probeOutcome{class: probeErrorStatus, detail: fmt.Sprintf("status %d", resp.StatusCode)}
	}
	return probeOutcome{class: probeNotServed, detail: fmt.Sprintf("unexpected status %d", resp.StatusCode)}
}

func readFramedBody(br *bufio.Reader, fields []HeaderField, want int) ([]byte, error) {
	if hasChunkedHeader(fields) {
		body, _, err := parseChunked(br)
		if err != nil {
			return nil, fmt.Errorf("chunked body: %w", err)
		}
		if len(body) != want {
			return nil, fmt.Errorf("chunked body length want %d, got %d", want, len(body))
		}
		return body, nil
	}
	n, ok, err := contentLength(fields)
	if err != nil || !ok {
		return nil, fmt.Errorf("Content-Length missing or invalid (ok=%v err=%v)", ok, err)
	}
	if n != int64(want) {
		return nil, fmt.Errorf("Content-Length want %d, got %d", want, n)
	}
	body := make([]byte, want)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, err
	}
	return body, nil
}

func bodyReaderFor(br *bufio.Reader, fields []HeaderField) (io.Reader, error) {
	if hasChunkedHeader(fields) {
		return &chunkedStreamReader{br: br}, nil
	}
	n, ok, err := contentLength(fields)
	if err != nil || !ok || n <= 0 {
		return nil, fmt.Errorf("response body framing invalid (ok=%v n=%d err=%v)", ok, n, err)
	}
	return io.LimitReader(br, n), nil
}

func limits6Route(ctx context.Context, cc *CaseContext, k *env.KDC, direct bool) error {
	route := "upstream route"
	if direct {
		route = "direct route"
	}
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

	seedBase := int64(6100)
	if direct {
		seedBase = 7100
	}
	type tunnelPayload struct {
		client, server         []byte
		clientHash, serverHash [32]byte
	}
	tunnelPayloads := make([]tunnelPayload, limits6TunnelCount)
	for i := range tunnelPayloads {
		cp := seededPayload(limits6PayloadLen, seedBase+int64(i*2))
		sp := seededPayload(limits6PayloadLen, seedBase+int64(i*2+1))
		tunnelPayloads[i] = tunnelPayload{
			client: cp, server: sp,
			clientHash: sha256.Sum256(cp), serverHash: sha256.Sum256(sp),
		}
	}
	plainPayload := seededPayload(limits6PayloadLen, seedBase+100)
	plainHash := sha256.Sum256(plainPayload)

	startTunnels := make(chan struct{})
	releasePlain := make(chan struct{})
	done := make(chan struct{})
	var startOnce, plainOnce sync.Once
	stopTunnels := func() { startOnce.Do(func() { close(startTunnels) }) }
	stopPlain := func() { plainOnce.Do(func() { close(releasePlain) }) }

	tunnelResults := make(chan error, limits6TunnelCount+4)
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
	runTunnelExchange := func(idx int, c net.Conn, r io.Reader) {
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		sendErr := make(chan error, 1)
		go func() { sendErr <- writeAllConn(c, tunnelPayloads[idx].server) }()
		h := sha256.New()
		n, rerr := io.CopyN(h, r, int64(limits6PayloadLen))
		if rerr != nil || n != int64(limits6PayloadLen) {
			_ = c.Close()
			<-sendErr
			tunnelResults <- fmt.Errorf("tunnel %d server received %d of %d client bytes: %w", idx+1, n, limits6PayloadLen, rerr)
			return
		}
		var got [32]byte
		copy(got[:], h.Sum(nil))
		if got != tunnelPayloads[idx].clientHash {
			_ = c.Close()
			<-sendErr
			tunnelResults <- fmt.Errorf("tunnel %d server received a different client payload (swapped or shifted stream)", idx+1)
			return
		}
		if err := <-sendErr; err != nil {
			tunnelResults <- fmt.Errorf("tunnel %d server writing %d bytes toward client: %w", idx+1, limits6PayloadLen, err)
			return
		}
		tunnelResults <- nil
	}
	runPlainResponse := func(c net.Conn) {
		head := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(plainPayload))
		if _, err := io.WriteString(c, head); err != nil {
			plainResults <- fmt.Errorf("write plain response head: %w", err)
			return
		}
		if !waitPlain() {
			plainResults <- nil
			return
		}
		_ = c.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if err := writeAllConn(c, plainPayload); err != nil {
			plainResults <- fmt.Errorf("write plain response body: %w", err)
			return
		}
		plainResults <- nil
	}

	var plainTargetAddr, mixedAddr, idleTargetAddr string
	var plainHost string
	var stopPlainTarget, stopMixed, stopIdle func()
	tunnelTargets := make([]string, limits6TunnelCount)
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
	for i := 0; i < limits6TunnelCount; i++ {
		idx := i
		handler := func(c net.Conn) {}
		if direct {
			handler = func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				if !waitStart() {
					return
				}
				runTunnelExchange(idx, c, c)
			}
		}
		addr, stop, err := startRawTarget(handler)
		if err != nil {
			return err
		}
		defer stop()
		tunnelTargets[idx] = addr
	}
	if direct {
		plainHost = "127.0.0.1:80"
		plainTargetAddr, stopPlainTarget, err = startRawTarget(func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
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
		plainHost = plainTargetAddr
	} else {
		plainHost = "127.0.0.1:80"
		mixedAddr, stopMixed, err = startRawTarget(func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			br := bufio.NewReader(c)
			req, err := ReadRequest(br, false)
			if err != nil {
				return
			}
			if req.Method == "CONNECT" {
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				if req.Target == idleTargetAddr {
					_ = c.SetDeadline(time.Time{})
					buf := make([]byte, 1024)
					for {
						if _, err := br.Read(buf); err != nil {
							return
						}
					}
				}
				idx := -1
				for j, target := range tunnelTargets {
					if req.Target == target {
						idx = j
						break
					}
				}
				if idx < 0 {
					tunnelResults <- fmt.Errorf("unexpected CONNECT target %q", req.Target)
					return
				}
				if !waitStart() {
					return
				}
				runTunnelExchange(idx, c, br)
				return
			}
			runPlainResponse(c)
		})
		if err != nil {
			return err
		}
		defer stopMixed()
	}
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
	for i := 0; i < limits6TunnelCount; i++ {
		conn, err := net.DialTimeout("tcp", cp.Addr, 5*time.Second)
		if err != nil {
			return fmt.Errorf("FEAT-LIMITS-6: establish tunnel %d: %w", i+1, err)
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		target := tunnelTargets[i]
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
	if _, err := io.WriteString(plainConn, fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", plainHost, plainHost)); err != nil {
		return fmt.Errorf("FEAT-LIMITS-6: plain request write: %w", err)
	}
	plainBR := bufio.NewReader(plainConn)
	code, plainFields, err := readResponseHeadInfo(plainBR)
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-6: plain response head: %w", err)
	}
	if code != 200 {
		return fmt.Errorf("FEAT-LIMITS-6: plain response status: want 200, got %d", code)
	}

	idleConns, probeOutcome, err := exhaustDescriptors(ctx, cp, idleTargetAddr, limit)
	defer func() {
		for _, c := range idleConns {
			_ = c.Close()
		}
	}()
	if err != nil {
		return err
	}
	fdCount, err := countFDs(proxyPID)
	if err != nil {
		return fmt.Errorf("FEAT-LIMITS-6: count descriptors at release: %w", err)
	}
	switch {
	case fdCount >= limit-1:
		// Descriptor exhaustion is shown by the count itself.
	case probeOutcome.class == probeErrorStatus || probeOutcome.class == probeNotServed:
		fmt.Fprintf(os.Stderr, "FEAT-LIMITS-6: %s: %d open descriptors (limit %d, want at least %d at release); allowed alternative: new connection %s (%s)\n",
			route, fdCount, limit, limit-1, probeOutcome.label(), probeOutcome.detail)
	default:
		return fmt.Errorf("FEAT-LIMITS-6: setup failed: %d open descriptors is below limit-1 %d and the new connection probe was %s (%s)",
			fdCount, limit-1, probeOutcome.label(), probeOutcome.detail)
	}
	stopTunnels()
	stopPlain()

	type transferResult struct {
		what string
		err  error
	}
	clientResults := make(chan transferResult, limits6TunnelCount+1)
	for i, t := range tunnels {
		go func(i int, t tunnelClient) {
			_ = t.conn.SetDeadline(time.Now().Add(15 * time.Second))
			sendErr := make(chan error, 1)
			go func() { sendErr <- writeAllConn(t.conn, tunnelPayloads[i].client) }()
			h := sha256.New()
			n, rerr := io.CopyN(h, t.br, int64(limits6PayloadLen))
			if rerr != nil || n != int64(limits6PayloadLen) {
				clientResults <- transferResult{what: fmt.Sprintf("tunnel %d client read", i+1), err: fmt.Errorf("got %d of %d bytes: %w", n, limits6PayloadLen, rerr)}
				<-sendErr
				return
			}
			var got [32]byte
			copy(got[:], h.Sum(nil))
			if got != tunnelPayloads[i].serverHash {
				clientResults <- transferResult{what: fmt.Sprintf("tunnel %d server hash", i+1), err: errors.New("received bytes do not match this tunnel's 4 MiB server payload (swapped or shifted stream)")}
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
		_ = plainConn.SetDeadline(time.Now().Add(15 * time.Second))
		body, err := readFramedBody(plainBR, plainFields, len(plainPayload))
		if err != nil {
			clientResults <- transferResult{what: "plain response", err: err}
			return
		}
		if sha256.Sum256(body) != plainHash {
			clientResults <- transferResult{what: "plain response", err: errors.New("received bytes do not match the plain response payload")}
			return
		}
		clientResults <- transferResult{what: "plain response"}
	}()
	var failures []error
	for range limits6TunnelCount + 1 {
		r := <-clientResults
		if r.err != nil {
			failures = append(failures, fmt.Errorf("FEAT-LIMITS-6: %s: %w", r.what, r.err))
		}
	}
	for i := 0; i < limits6TunnelCount; i++ {
		select {
		case err := <-tunnelResults:
			if err != nil {
				failures = append(failures, fmt.Errorf("FEAT-LIMITS-6: tunnel server: %w", err))
			}
		case <-time.After(5 * time.Second):
			failures = append(failures, fmt.Errorf("FEAT-LIMITS-6: only %d of %d tunnel servers completed", i, limits6TunnelCount))
			i = limits6TunnelCount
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

func exhaustDescriptors(ctx context.Context, cp *capturedProxy, target string, limit int) ([]net.Conn, probeOutcome, error) {
	var idle []net.Conn
	cleanup := func() {
		for _, c := range idle {
			_ = c.Close()
		}
	}
	var outcome probeOutcome
	for i := 0; i < limits6MaxIdle; i++ {
		select {
		case <-ctx.Done():
			cleanup()
			return nil, outcome, ctx.Err()
		default:
		}
		conn, err := net.DialTimeout("tcp", cp.Addr, time.Second)
		if err != nil {
			outcome = probeOutcome{class: probeNotServed, detail: fmt.Sprintf("dial: %v", err)}
			break
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if _, err := io.WriteString(conn, req); err != nil {
			_ = conn.Close()
			outcome = probeOutcome{class: probeNotServed, detail: fmt.Sprintf("write: %v", err)}
			break
		}
		resp, err := ReadResponse(bufio.NewReader(conn), true)
		if err != nil {
			_ = conn.Close()
			outcome = probeOutcome{class: probeNotServed, detail: fmt.Sprintf("no response: %v", err)}
			break
		}
		if resp.StatusCode == 200 {
			idle = append(idle, conn)
			continue
		}
		_ = conn.Close()
		if resp.StatusCode >= 400 {
			outcome = probeOutcome{class: probeErrorStatus, detail: fmt.Sprintf("status %d", resp.StatusCode)}
		} else {
			outcome = probeOutcome{class: probeNotServed, detail: fmt.Sprintf("unexpected status %d", resp.StatusCode)}
		}
		break
	}
	if len(idle) >= limits6MaxIdle {
		outcome = probeNewConnection(cp.Addr, target, 2*time.Second)
		if outcome.class == probeServedNormally {
			cleanup()
			return nil, outcome, fmt.Errorf("FEAT-LIMITS-6: setup failed: new connections are still served normally after %d idle connections with ulimit -n %d", len(idle), limit)
		}
	}
	return idle, outcome, nil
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

func countFDSplit(pid int) (sockets, other int, err error) {
	children := procChildren()
	queue := []int{pid}
	seen := map[int]bool{}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if seen[p] {
			continue
		}
		seen[p] = true
		entries, rerr := os.ReadDir(fmt.Sprintf("/proc/%d/fd", p))
		if rerr != nil {
			if os.IsNotExist(rerr) {
				continue
			}
			return 0, 0, fmt.Errorf("read /proc/%d/fd: %w", p, rerr)
		}
		for _, entry := range entries {
			link, lerr := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", p, entry.Name()))
			if lerr != nil {
				// The descriptor can close between ReadDir and Readlink.
				continue
			}
			if strings.HasPrefix(link, "socket:") {
				sockets++
			} else {
				other++
			}
		}
		for _, child := range children[p] {
			if !seen[child] {
				queue = append(queue, child)
			}
		}
	}
	return sockets, other, nil
}

func waitFDSplitCalm(ctx context.Context, pid int, limit time.Duration) (int, int, error) {
	deadline := time.Now().Add(limit)
	var lastS, lastO int
	have := false
	stableSince := time.Now()
	for {
		s, o, err := countFDSplit(pid)
		if err != nil {
			return 0, 0, err
		}
		now := time.Now()
		if have && s == lastS && o == lastO {
			if now.Sub(stableSince) >= 300*time.Millisecond {
				return s, o, nil
			}
		} else {
			have = true
			lastS, lastO = s, o
			stableSince = now
		}
		if now.After(deadline) {
			return lastS, lastO, fmt.Errorf("descriptor count did not stay stable for 300 ms within %s (sockets=%d other=%d)", limit, lastS, lastO)
		}
		select {
		case <-ctx.Done():
			return 0, 0, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

type transferGate struct {
	release chan struct{}
	cut     bool
}

type transferGates struct {
	mu    sync.Mutex
	next  atomic.Int64
	gates map[int64]*transferGate
}

func newTransferGates() *transferGates {
	return &transferGates{gates: map[int64]*transferGate{}}
}

func (g *transferGates) add(cut bool) (int64, *transferGate) {
	id := g.next.Add(1)
	gate := &transferGate{release: make(chan struct{}), cut: cut}
	g.mu.Lock()
	g.gates[id] = gate
	g.mu.Unlock()
	return id, gate
}

func (g *transferGates) get(id int64) *transferGate {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gates[id]
}

func (g *transferGates) remove(id int64) {
	g.mu.Lock()
	delete(g.gates, id)
	g.mu.Unlock()
}

func transferIDFromRequest(req *Message) (int64, error) {
	for _, f := range req.Fields {
		if strings.EqualFold(f.Name, "X-Transfer-Id") {
			id, err := strconv.ParseInt(strings.TrimSpace(f.Value), 10, 64)
			if err != nil {
				return 0, fmt.Errorf("bad X-Transfer-Id %q: %w", f.Value, err)
			}
			return id, nil
		}
	}
	return 0, errors.New("request has no X-Transfer-Id header")
}

func readTransferID(br *bufio.Reader) (int64, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return 0, err
	}
	line = strings.TrimSpace(line)
	rest, ok := strings.CutPrefix(line, "T ")
	if !ok {
		return 0, fmt.Errorf("bad tunnel transfer id line %q", line)
	}
	return strconv.ParseInt(rest, 10, 64)
}

type chunkedStreamReader struct {
	br        *bufio.Reader
	remaining int64
	done      bool
	pending   error
}

func (r *chunkedStreamReader) Read(p []byte) (int, error) {
	if r.pending != nil {
		err := r.pending
		r.pending = nil
		return 0, err
	}
	if r.done {
		return 0, io.EOF
	}
	if r.remaining == 0 {
		line, err := readLineLimited(r.br, 1<<20)
		if err != nil {
			return 0, err
		}
		sizePart := line
		if i := strings.IndexByte(sizePart, ';'); i >= 0 {
			sizePart = sizePart[:i]
		}
		n, err := strconv.ParseInt(strings.TrimSpace(sizePart), 16, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("bad chunk size %q", line)
		}
		if n == 0 {
			for {
				tline, err := readLineLimited(r.br, 1<<20)
				if err != nil {
					return 0, err
				}
				if tline == "" {
					r.done = true
					return 0, io.EOF
				}
			}
		}
		r.remaining = n
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.br.Read(p)
	r.remaining -= int64(n)
	if err != nil {
		return n, err
	}
	if r.remaining == 0 {
		crlf, cerr := readLineLimited(r.br, 16)
		if cerr != nil {
			if n > 0 {
				r.pending = cerr
				return n, nil
			}
			return 0, cerr
		}
		if crlf != "" {
			e := fmt.Errorf("chunk is not followed by CRLF: %q", crlf)
			if n > 0 {
				r.pending = e
				return n, nil
			}
			return 0, e
		}
	}
	return n, nil
}

const limits7NormalLen = 1 << 20

func limits7Route(ctx context.Context, cc *CaseContext, k *env.KDC, direct bool) error {
	payload := seededPayload(16<<20, 1313)
	const cutPrefixLen = 256 << 10
	gates := newTransferGates()
	gateLength := func(g *transferGate) int {
		if g.cut {
			return len(payload)
		}
		return limits7NormalLen
	}
	writeGate := func(c net.Conn, g *transferGate, head string) {
		length := gateLength(g)
		if head != "" {
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c, head); err != nil {
				return
			}
		}
		obj := payload[:length]
		if !g.cut {
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = writeAllConn(c, obj)
			return
		}
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if err := writeAllConn(c, obj[:cutPrefixLen]); err != nil {
			return
		}
		select {
		case <-g.release:
		case <-time.After(10 * time.Second):
			return
		}
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = writeAllConn(c, obj[cutPrefixLen:])
	}
	plainHead := func(g *transferGate) string {
		return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", gateLength(g))
	}
	var tunAddr, plainAddr, upAddr string
	var stopTun, stopPlain, stopUp func()
	var err error
	writeBulkTunnel := func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		id, err := readTransferID(bufio.NewReader(c))
		if err != nil {
			return
		}
		g := gates.get(id)
		if g == nil {
			return
		}
		writeGate(c, g, "")
	}
	answerPlain := func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		req, err := ReadRequest(bufio.NewReader(c), false)
		if err != nil {
			return
		}
		id, err := transferIDFromRequest(req)
		if err != nil {
			return
		}
		g := gates.get(id)
		if g == nil {
			return
		}
		writeGate(c, g, plainHead(g))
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
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			br := bufio.NewReader(c)
			req, err := ReadRequest(br, false)
			if err != nil {
				return
			}
			if req.Method == "CONNECT" {
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				id, err := readTransferID(br)
				if err != nil {
					return
				}
				g := gates.get(id)
				if g == nil {
					return
				}
				writeGate(c, g, "")
				return
			}
			id, err := transferIDFromRequest(req)
			if err != nil {
				return
			}
			g := gates.get(id)
			if g == nil {
				return
			}
			writeGate(c, g, plainHead(g))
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
				buf := make([]byte, limits7NormalLen)
				for idx := range jobs {
					if err := oneTransfer(p.Addr, direct, tunAddr, plainAddr, payload, gates, buf, idx); err != nil {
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
	if _, _, err := waitFDSplitCalm(ctx, pid, 5*time.Second); err != nil {
		return fmt.Errorf("FEAT-LIMITS-7: after warm-up: %w", err)
	}
	var sockets, others [5]int
	for batch := 1; batch <= 4; batch++ {
		if err := runBatch(100, fmt.Sprintf("batch %d", batch)); err != nil {
			return fmt.Errorf("FEAT-LIMITS-7: %w", err)
		}
		s, o, err := waitFDSplitCalm(ctx, pid, 5*time.Second)
		if err != nil {
			return fmt.Errorf("FEAT-LIMITS-7: after batch %d: %w", batch, err)
		}
		sockets[batch] = s
		others[batch] = o
	}
	if sockets[4] > sockets[1]+1 {
		return fmt.Errorf("FEAT-LIMITS-7: sockets rose from %d after batch 1 to %d after batch 4 (both routes mixed; want at most 1 more); connections that end must return their descriptors",
			sockets[1], sockets[4])
	}
	if others[2] > others[1] && others[3] > others[2] && others[4] > others[3] {
		return fmt.Errorf("FEAT-LIMITS-7: other descriptors rose in each of batches 2, 3 and 4: %d -> %d -> %d -> %d",
			others[1], others[2], others[3], others[4])
	}
	if others[4]-others[1] > 80 {
		return fmt.Errorf("FEAT-LIMITS-7: other descriptors rose from %d after batch 1 to %d after batch 4 (growth %d, want at most 80)",
			others[1], others[4], others[4]-others[1])
	}
	return nil
}

func oneTransfer(proxyAddr string, direct bool, tunAddr, plainAddr string, payload []byte, gates *transferGates, buf []byte, idx int) error {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	kind := idx % 4
	plain := kind == 0 || kind == 2
	cut := kind >= 2
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	id, gate := gates.add(cut)
	defer gates.remove(id)
	var releaseOnce sync.Once
	releaseGate := func() { releaseOnce.Do(func() { close(gate.release) }) }
	if cut {
		defer releaseGate()
	}
	if plain {
		host := plainAddr
		if !direct {
			host = "127.0.0.1:1"
		}
		req := fmt.Sprintf("GET http://%s/%d HTTP/1.1\r\nHost: %s\r\nX-Transfer-Id: %d\r\n\r\n", host, idx, host, id)
		if _, err := io.WriteString(conn, req); err != nil {
			return fmt.Errorf("plain write request: %w", err)
		}
		br := bufio.NewReader(conn)
		code, fields, err := readResponseHeadInfo(br)
		if err != nil {
			return fmt.Errorf("plain response head: %w", err)
		}
		if code != 200 {
			return fmt.Errorf("plain response status: want 200, got %d", code)
		}
		if cut {
			r, err := bodyReaderFor(br, fields)
			if err != nil {
				return fmt.Errorf("plain response framing: %w", err)
			}
			if _, err := io.ReadFull(r, buf[:256<<10]); err != nil {
				return fmt.Errorf("plain cut read: %w", err)
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = conn.Close()
			releaseGate()
			return nil
		}
		body, err := readFramedBody(br, fields, limits7NormalLen)
		if err != nil {
			return fmt.Errorf("plain response body: %w", err)
		}
		if !bytes.Equal(body, payload[:limits7NormalLen]) {
			return errors.New("plain response body differs from the 1 MiB pattern")
		}
		return nil
	}
	target := tunAddr
	if !direct {
		target = "127.0.0.1:443"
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
	if _, err := fmt.Fprintf(conn, "T %d\n", id); err != nil {
		return fmt.Errorf("tunnel write transfer id: %w", err)
	}
	if cut {
		if _, err := io.ReadFull(br, buf[:256<<10]); err != nil {
			return fmt.Errorf("tunnel cut read: %w", err)
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = conn.Close()
		releaseGate()
		return nil
	}
	if _, err := io.ReadFull(br, buf[:limits7NormalLen]); err != nil {
		return fmt.Errorf("tunnel data read: %w", err)
	}
	if !bytes.Equal(buf[:limits7NormalLen], payload[:limits7NormalLen]) {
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
		Catches: "uses an unsolicited response behind a 1 MiB body as the answer to the next request, or relays, garbles or cuts off a later second response", Run: runUnsolicitedAfterBulk})
	registerCoded(CodedCase{ID: "limits-4-after-client-pause", Catalogue: "FEAT-LIMITS-4", Parallel: true,
		Catches: "does not close both connections within 1 s + 2 s after a paused client reads the last byte, keeps the server open, or corrupts or truncates the body prefix", Run: runLimits4AfterClientPause})
	registerCoded(CodedCase{ID: "tunnel-1-early-payload", Catalogue: "FEAT-TUNNEL-1.wire", Parallel: true,
		Catches: "closes a tunnel that made downstream progress for 3 s, loses early or later payload, or does not carry early bytes before the server marker", Run: runTunnel1EarlyPayload})
	registerCoded(CodedCase{ID: "limits-6-no-descriptors", Catalogue: "FEAT-LIMITS-6", Parallel: true,
		Catches: "damages established tunnel or response bytes at descriptor exhaustion, swaps or shifts streams, or still serves new connections after 200 idle tunnels", Run: runLimits6NoDescriptors})
	registerCoded(CodedCase{ID: "limits-7-descriptors-returned", Catalogue: "FEAT-LIMITS-7", Parallel: true,
		Catches: "leaks sockets or other descriptors across batches, or fails to return descriptors after a cut transfer resets during a large blocked write", Run: runLimits7DescriptorsReturned})
}
