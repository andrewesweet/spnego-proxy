package contract

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// HTTP-14 applies to the client's hop. A server's own close option
// does not decide whether the proxy can read the next client request.
func announcesClose(m *Message) bool {
	for _, line := range m.Values("Connection") {
		for token := range strings.SplitSeq(line, ",") {
			if strings.EqualFold(strings.Trim(token, " \t"), "close") {
				return true
			}
		}
	}
	return false
}

func errorConnection(m *Message, close bool) error {
	if announcesClose(m) != close {
		return fmt.Errorf("HTTP-14: want Connection close=%t, got %q", close, m.Values("Connection"))
	}
	return nil
}

// The first refusal must leave this socket usable. The second request
// explicitly ends it. Neither request should reach the upstream.
func runCredentialReuse(ctx context.Context, cc *CaseContext) error {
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
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-user", "unknown-user")
	if err != nil {
		return err
	}
	defer p.Stop()
	c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(12 * time.Second))
	br := bufio.NewReader(c)
	for i, req := range []string{testGET, "GET http://example.com/two HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"} {
		if _, err := io.WriteString(c, req); err != nil {
			return err
		}
		m, err := ReadResponse(br, false)
		if err != nil {
			return fmt.Errorf("refusal %d: %w", i+1, err)
		}
		if err := cc.refused(m, "unknown user", 500, 0, ""); err != nil {
			return err
		}
		if err := errorConnection(m, i == 1); err != nil {
			return err
		}
	}
	if len(up.Requests()) != 0 {
		return wireFailure("forwarded despite a local refusal")
	}
	return endOfAnswer(br)
}

func init() {
	for _, row := range []struct {
		id, catches string
		run         func(context.Context, *CaseContext) error
	}{
		{"place", "forgets the idle timeout or frees a client place on a persistent error", errorPlace},
		{"boundaries", "reuses unread content, ignores a close option or contradicts the Connection field", localRefusal("loop")},
		{"unread-dial", "reuses a client with unread content after a direct dial fails", localRefusal("dial")},
		{"unread-login", "reuses a client with unread content after login fails", localRefusal("login")},
		{"shutdown", "promises reuse while stopping", failedDuringShutdown},
		{"partial-chunk", "promises reuse on an unfinished chunk without an interim response", partialChunk},
		{"pipeline", "loses or contaminates the request pipelined after a complete upload", failedUpload},
		{"interim", "keeps the client after a 103 followed by a local error", refusalAfterInterim(false)},
		{"mid-chunk", "keeps the client after a local error within a chunk", refusalAfterInterim(true)},
	} {
		registerCoded(CodedCase{ID: "errors-1-" + row.id, Catalogue: "FEAT-ERRORS-1", Parallel: true, Catches: row.catches, Run: row.run})
	}
	registerCoded(CodedCase{ID: "errors-1-credential-reuse", Catalogue: "FEAT-ERRORS-1", Parallel: true, Catches: "closes a persistent client after a credential refusal or ignores its next close option", Run: runCredentialReuse})
}

// A terminal OPTIONS has a distinct answer and needs neither the
// failing destination nor a working credential. It ends the trial.
const probeRequest = "OPTIONS http://example.com/probe HTTP/1.1\r\nHost: example.com\r\nMax-Forwards: 0\r\nConnection: close\r\n\r\n"

func probeReuse(c io.Writer, br *bufio.Reader) error {
	if _, err := io.WriteString(c, probeRequest); err != nil {
		return fmt.Errorf("send next request: %w", err)
	}
	return readProbe(br)
}

func readProbe(br *bufio.Reader) error {
	m, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("answer to next request: %w", err)
	}
	if m.StatusCode != 200 || len(m.Body) != 0 || !strings.Contains(m.Joined("Allow"), "OPTIONS") {
		return fmt.Errorf("want terminal OPTIONS after refusal, got %q with Allow %q", m.StatusLine, m.Joined("Allow"))
	}
	return errorConnection(m, true)
}

// Fail before forwarding at three different points. A declared body
// is still part of the request at every one of them.
func localRefusal(reason string) func(context.Context, *CaseContext) error {
	return func(ctx context.Context, cc *CaseContext) error {
		var forwarded atomic.Bool
		addr, stop, err := startRawTarget(func(c net.Conn) {
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			var b [1]byte
			if n, _ := c.Read(b[:]); n > 0 {
				forwarded.Store(true)
			}
		})
		if err != nil {
			return err
		}
		defer stop()
		var flags []string
		host, token := "example.com", "proxy_loop_detected"
		switch reason {
		case "login":
			flags = []string{"-user", "unknown-user"}
		case "dial":
			host, err = freeClosedAddr()
			if err != nil {
				return err
			}
			flags = []string{"-noproxy", "127.0.0.1"}
			token = "connection_refused"
		}
		k, p, err := ruleKDCAndProxy(ctx, cc, addr, flags...)
		if err != nil {
			return err
		}
		defer k.Stop()
		defer p.Stop()
		via := ""
		if reason == "loop" {
			name, err := WaitPseudonym(ctx, p)
			if err != nil {
				return err
			}
			via = "Via: 1.1 " + name + "\r\n"
		}
		const cl = "Content-Length: 4\r\n"
		var failures []error
		for _, tc := range []struct {
			label, version, fields, body, late string
			optional                           bool
		}{
			{"declared only", "1.1", cl, "", "", false},
			{"late content", "1.1", cl, "", "late", false},
			{"expect without content", "1.1", cl + "Expect: 100-continue\r\n", "", "", false},
			{"complete at sender", "1.1", cl, "sent", "", true},
			{"old client", "1.0", "Connection: keep-alive\r\n", "", "", false},
			{"close option", "1.1", "Connection: keep-alive\r\nConnection: Foo, cLoSe\r\n", "", "", false},
		} {
			if reason != "loop" && (tc.optional || !strings.HasPrefix(tc.fields, cl)) {
				continue
			}
			err := func() error {
				c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
				if err != nil {
					return err
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				path := "/local"
				if tc.optional {
					path = "/available"
				}
				req := "POST http://" + host + path + " HTTP/" + tc.version + "\r\nHost: " + host + "\r\n" + via + tc.fields + "\r\n" + tc.body
				if _, err := io.WriteString(c, req); err != nil {
					return err
				}
				br := bufio.NewReader(c)
				m, err := ReadResponse(br, false)
				if err != nil {
					return err
				}
				if strings.Contains(tc.fields, "Expect:") && m.StatusCode == 100 {
					m, err = ReadResponse(br, false)
					if err != nil {
						return err
					}
				}
				if reason == "login" {
					if err := cc.refused(m, "unknown user", 500, 0, ""); err != nil {
						return err
					}
				} else {
					if m.StatusCode != 502 {
						return fmt.Errorf("want 502, got %d", m.StatusCode)
					}
					if err := checkOwnError(m.Fields, token); err != nil {
						return err
					}
				}
				// Only the proxy knows whether it consumed the complete body.
				// Its announcement chooses the obligation, not the verdict.
				if tc.optional && !announcesClose(m) {
					if err := probeReuse(c, br); err != nil {
						return err
					}
					return endOfAnswer(br)
				}
				if err := errorConnection(m, true); err != nil {
					return err
				}
				if tc.late != "" {
					// The peer may already have closed.
					_, _ = io.WriteString(c, tc.late)
				}
				return endOfAnswer(br)
			}()
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", tc.label, err))
			}
		}
		stop()
		if forwarded.Load() {
			failures = append(failures, errors.New("forwarded bytes after local refusal"))
		}
		return errors.Join(failures...)
	}

}

const nextGET = "GET http://example.com/second HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"

// Make consumption observable. The server gives the proxy a malformed
// response only after receiving the first request in full. It must see
// exactly the next GET on a fresh connection, with none of the upload.
func failedUpload(ctx context.Context, cc *CaseContext) error {
	for _, body := range []string{"Content-Length: 8\r\n\r\nbody-one", "Transfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n8\r\nbody-one\r\n0\r\nX-End: marker-one\r\n\r\n"} {
		if err := pipelineAfterUpload(ctx, cc, body); err != nil {
			return fmt.Errorf("%s: %w", strings.SplitN(body, ":", 2)[0], err)
		}
	}
	return nil
}

func pipelineAfterUpload(ctx context.Context, cc *CaseContext, body string) error {
	var first, second atomic.Int32
	var trailerSeen atomic.Bool
	srv, err := startRuleServer(func(s *ruleServer, i int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		br := bufio.NewReader(c)
		m, err := ReadRequest(br, false)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.AddErr("request: %v", err)
			}
			return
		}
		switch m.Target {
		case "http://example.com/first":
			first.Add(1)
			trailerSeen.Store(strings.Join(m.TrailerValues("X-End"), ",") == "marker-one")
			if m.Method != "POST" || string(m.Body) != "body-one" {
				s.AddErr("first request changed")
				return
			}
			_, _ = io.WriteString(c, "NOT HTTP\r\n\r\n")
			if _, err := br.ReadByte(); err == nil {
				s.AddErr("extra byte on failed upstream connection")
			}
		case "http://example.com/second":
			second.Add(1)
			if m.Method != "GET" || len(m.Body) != 0 || bytes.Contains(m.RawHead, []byte("body-one")) || bytes.Contains(m.RawHead, []byte("marker-one")) {
				s.AddErr("second request contains part of the first")
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecond")
		default:
			s.AddErr("unexpected target %q", m.Target)
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	k, p, err := ruleKDCAndProxy(ctx, cc, srv.Addr())
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()
	c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(c, "POST http://example.com/first HTTP/1.1\r\nHost: example.com\r\n"+body+nextGET); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	m, err := ReadResponse(br, false)
	if err != nil {
		return err
	}
	if m.StatusCode != 502 {
		return fmt.Errorf("first response: want 502, got %d", m.StatusCode)
	}
	if err := checkOwnError(m.Fields, "http_protocol_error"); err != nil {
		return err
	}
	// A proxy may have emitted the last chunk without reading the
	// trailers. Only require reuse when consumption is observable.
	optional := strings.HasPrefix(body, "Transfer-Encoding") && !trailerSeen.Load()
	wantSecond := int32(1)
	if optional && announcesClose(m) {
		wantSecond = 0
	} else {
		if err := errorConnection(m, false); err != nil {
			return err
		}
		m, err = ReadResponse(br, false)
		if err != nil {
			return fmt.Errorf("second response: %w", err)
		}
		if m.StatusCode != 200 || string(m.Body) != "second" {
			return fmt.Errorf("wrong second response: %d %q", m.StatusCode, m.Body)
		}
	}
	if err := endOfAnswer(br); err != nil {
		return err
	}
	srv.Close()
	if first.Load() != 1 || second.Load() != wantSecond {
		return fmt.Errorf("upstream got %d first and %d second requests", first.Load(), second.Load())
	}
	if errs := srv.Errors(); len(errs) > 0 {
		return errors.New(strings.Join(errs, ", "))
	}
	return nil
}

// A sent 1xx also prevents persistence. In the upload trial the proxy
// has passed a prefix of one chunk, but the client never ends the chunk.
func refusalAfterInterim(upload bool) func(context.Context, *CaseContext) error {
	return func(ctx context.Context, cc *CaseContext) error {
		seen := make(chan struct{}, 1)
		srv, err := startRuleServer(func(s *ruleServer, i int, c net.Conn) {
			_ = c.SetDeadline(time.Now().Add(8 * time.Second))
			br := bufio.NewReader(c)
			if _, err := ReadRequest(br, true); err != nil {
				return
			}
			if upload {
				_, _ = io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n")
				// Observe actual content, independent of the upstream framing.
				if _, err := br.ReadString('!'); err != nil {
					return
				}
			} else {
				_, _ = io.WriteString(c, "HTTP/1.1 103 Early Hints\r\n\r\n")
			}
			select {
			case seen <- struct{}{}:
			default:
			}
			_, _ = io.WriteString(c, "NOT HTTP\r\n\r\n")
			_, _ = io.Copy(io.Discard, br)
		})
		if err != nil {
			return err
		}
		defer srv.Close()
		k, p, err := ruleKDCAndProxy(ctx, cc, srv.Addr())
		if err != nil {
			return err
		}
		defer k.Stop()
		defer p.Stop()
		c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(7 * time.Second))
		req, interim := testGET, 103
		if upload {
			req, interim = "POST http://example.com/one HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n", 100
		}
		if _, err := io.WriteString(c, req); err != nil {
			return err
		}
		br := bufio.NewReader(c)
		m, err := ReadResponse(br, false)
		if err != nil {
			return err
		}
		if m.StatusCode != interim {
			return fmt.Errorf("want %d, got %d", interim, m.StatusCode)
		}
		if upload {
			if _, err := io.WriteString(c, "40000\r\n"+strings.Repeat("a", 64<<10)+"!"+strings.Repeat("a", 64<<10)); err != nil {
				return err
			}
		}
		m, err = ReadResponse(br, false)
		select {
		case <-seen:
		default:
			return notMeasured("could not deliver failure during upload")
		}
		if err != nil {
			return err
		}
		if m.StatusCode != 502 {
			return fmt.Errorf("want 502 after %d, got %d", interim, m.StatusCode)
		}
		if err := checkOwnError(m.Fields, "http_protocol_error"); err != nil {
			return err
		}
		if err := errorConnection(m, true); err != nil {
			return err
		}
		return endOfAnswer(br)
	}
}

// After the refusal there is still one client. Prove it holds the only
// place by queuing another request and then observing the handover.
func errorPlace(ctx context.Context, cc *CaseContext) error {
	k, p, err := ruleKDCAndProxy(ctx, cc, "127.0.0.1:1", "-max-conns", "1", "-read-timeout", "1s")
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()
	name, err := WaitPseudonym(ctx, p)
	if err != nil {
		return err
	}
	holder, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer holder.Close()
	_ = holder.SetDeadline(time.Now().Add(5 * time.Second))
	sent := time.Now()
	if _, err := io.WriteString(holder, getStart+"Via: 1.1 "+name+"\r\n\r\n"); err != nil {
		return err
	}
	first := bufio.NewReader(holder)
	m, err := ReadResponse(first, false)
	if err != nil {
		return err
	}
	if m.StatusCode != 502 {
		return fmt.Errorf("want 502 loop refusal, got %d", m.StatusCode)
	}
	if err := checkOwnError(m.Fields, "proxy_loop_detected"); err != nil {
		return err
	}
	if err := errorConnection(m, false); err != nil {
		return err
	}
	start := time.Now()
	if start.Sub(sent) > 150*time.Millisecond {
		return notMeasured("late observation of first answer")
	}
	waiting, err := dialRuleProxy(ctx, p.Addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer waiting.Close()
	_ = waiting.SetDeadline(start.Add(4 * time.Second))
	if _, err := io.WriteString(waiting, probeRequest); err != nil {
		return err
	}
	if time.Since(start) > 300*time.Millisecond {
		return notMeasured("late arrival of waiting client")
	}
	br := bufio.NewReader(waiting)
	_ = waiting.SetReadDeadline(start.Add(500 * time.Millisecond))
	if _, err := br.Peek(1); !isRuleTimeout(err) {
		if time.Since(start) > 800*time.Millisecond {
			return notMeasured("late check of waiting client")
		}
		return fmt.Errorf("second client not queued while the first was idle: %v", err)
	}
	_ = holder.SetReadDeadline(start.Add(2500 * time.Millisecond))
	if err := endOfAnswer(first); err != nil {
		return fmt.Errorf("idle client: %w", err)
	}
	_ = holder.Close() // release the final drain before the waiting deadline
	if time.Since(sent) < 800*time.Millisecond {
		return errors.New("idle socket ended before the read timeout")
	}
	_ = waiting.SetReadDeadline(start.Add(4 * time.Second))
	return readProbe(br)
}

// No interim response here. The reset interrupts the upload, so only
// the outstanding content bars reuse. Keep sending a prefix until the
// proxy has enough bytes to notice the reset on its next write.
func partialChunk(ctx context.Context, cc *CaseContext) error {
	seen := make(chan struct{}, 1)
	srv, err := startRuleServer(func(s *ruleServer, _ int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		br := bufio.NewReader(c)
		if _, err := ReadRequest(br, true); err != nil {
			return
		}
		if _, err := io.CopyN(io.Discard, br, 32768); err != nil {
			return
		}
		select {
		case seen <- struct{}{}:
		default:
		}
		closeRuleReset(c)
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	k, p, err := ruleKDCAndProxy(ctx, cc, srv.Addr())
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()
	c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(7 * time.Second))
	if _, err := io.WriteString(c, "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n1000000\r\n"); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := bytes.Repeat([]byte("a"), 32<<10)
		for range 256 {
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	}()
	defer func() { c.Close(); <-done }()
	br := bufio.NewReader(c)
	m, err := ReadResponse(br, false)
	select {
	case <-seen:
	default:
		return notMeasured("could not reset upstream during first chunk")
	}
	// The local error is the stimulus. A stalled write or a reset
	// that erased the answer does not establish a choice of framing.
	if isRuleTimeout(err) || isRuleReset(err) || errors.Is(err, io.EOF) {
		return notMeasured("no observable error head during unfinished chunk: %v", err)
	}
	if err != nil {
		return err
	}
	if m.StatusCode != 502 {
		return fmt.Errorf("want 502 during upload, got %d", m.StatusCode)
	}
	if err := errorConnection(m, true); err != nil {
		return err
	}
	return endOfAnswer(br)
}

func failedDuringShutdown(ctx context.Context, cc *CaseContext) error {
	ready, release := make(chan struct{}, 1), make(chan struct{})
	srv, err := startRuleServer(func(s *ruleServer, _ int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err := ReadRequest(bufio.NewReader(c), false); err != nil {
			return
		}
		select {
		case ready <- struct{}{}:
		default:
		}
		select {
		case <-release:
			_, _ = io.WriteString(c, "NOT HTTP\r\n\r\n")
		case <-s.Done():
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	k, p, err := ruleKDCAndProxy(ctx, cc, srv.Addr(), "-drain-timeout", "10s")
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()
	c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(9 * time.Second))
	if _, err := io.WriteString(c, testGET); err != nil {
		return err
	}
	select {
	case <-ready:
	case <-time.After(4 * time.Second):
		return errors.New("no request before shutdown")
	}
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	if err := waitListenerRefuses(p.Addr, 3*time.Second); err != nil {
		return err
	}
	close(release)
	br := bufio.NewReader(c)
	m, err := ReadResponse(br, false)
	if err != nil {
		return err
	}
	if m.StatusCode != 502 {
		return fmt.Errorf("want 502 during shutdown, got %d", m.StatusCode)
	}
	if err := errorConnection(m, true); err != nil {
		return err
	}
	return endOfAnswer(br)
}
