package contract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

const (
	headLimit = 1 << 20
	headSlack = 8 << 10
	getStart  = "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
)

type headRefusal struct {
	name, request string
	status        int
}

// Keep the sending side open. A FIN would let the proxy wait for EOF, and
// could conceal both a missing limit and a missing close after its response.
func refusedHeads(rows ...headRefusal) func(context.Context, *CaseContext) error {
	return func(ctx context.Context, cc *CaseContext) error {
		forwarded := make(chan struct{}, 1)
		addr, stop, err := startRawTarget(func(c net.Conn) {
			var b [1]byte
			if _, err := io.ReadFull(c, b[:]); err == nil {
				select {
				case forwarded <- struct{}{}:
				default:
				}
			}
		})
		if err != nil {
			return err
		}
		defer stop()
		k, p, err := ruleKDCAndProxy(ctx, cc, addr, "-read-timeout", "15s")
		if err != nil {
			return err
		}
		defer k.Stop()
		defer p.Stop()
		var failures []error
		for _, row := range rows {
			if err := row.check(p.Addr); err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", row.name, err))
			}
		}
		// Speculative connections alone are not a forward. The separate
		// TUNNEL-2 check also observes KDC traffic and connection attempts.
		select {
		case <-forwarded:
			failures = append(failures, errors.New("forwarded bytes for a refused request"))
		case <-time.After(vectorRefusalWindow):
		}
		return errors.Join(failures...)
	}
}

func (r headRefusal) check(addr string) error {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return r.exchange(c, bufio.NewReader(c))
}

func (r headRefusal) exchange(c net.Conn, br *bufio.Reader) error {
	n, err := io.WriteString(c, r.request)
	// A refusal can arrive before the final bytes of an oversized request.
	if err != nil && n <= headLimit {
		return err
	}
	m, err := ReadResponseFor(br, false, strings.SplitN(r.request, " ", 2)[0])
	if err != nil {
		return fmt.Errorf("want %d before the read timeout: %w", r.status, err)
	}
	if m.StatusCode != r.status {
		return fmt.Errorf("want %d, got %d", r.status, m.StatusCode)
	}
	if err := errorConnection(m, true); err != nil {
		return err
	}
	if err := checkOwnError(m.Fields, "http_request_error"); err != nil {
		return err
	}
	return endOfAnswer(br)
}

func endOfAnswer(br *bufio.Reader) error {
	if b, err := br.ReadByte(); err == nil {
		return fmt.Errorf("extra byte %#x after the answer", b)
	} else if !errors.Is(err, io.EOF) && !isRuleReset(err) {
		return fmt.Errorf("want connection close: %w", err)
	}
	return nil
}

func runLargeHeads(ctx context.Context, cc *CaseContext) error {
	const over = headLimit + headSlack + 1
	const target = "GET http://example.com/"
	const field = getStart + "X-Large: "
	const line = "X: 0123456789abcdef\r\n"
	return refusedHeads(
		headRefusal{"unfinished request line", target + strings.Repeat("x", over-len(target)), 414},
		headRefusal{"unfinished field", field + strings.Repeat("x", over-len(field)), 431},
		headRefusal{"whole section", field + strings.Repeat("x", over-len(field)-4) + "\r\n\r\n", 431},
		headRefusal{"many fields", getStart + strings.Repeat(line, over/len(line)) + "\r\n", 431},
	)(ctx, cc)
}

// Sample the contestant's private anonymous memory, excluding the KDC,
// harness, page cache and sockets. A missing counter is not a pass.
func anonymousKiB(pid int) (int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/smaps_rollup", pid))
	if err != nil {
		return 0, notMeasured("read proxy memory: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		var kib int
		if strings.HasPrefix(line, "Anonymous:") {
			if _, err := fmt.Sscanf(line, "Anonymous: %d kB", &kib); err == nil {
				return kib, nil
			}
		}
	}
	return 0, notMeasured("no anonymous memory counter for proxy")
}

func runHeadMemory(ctx context.Context, cc *CaseContext) error {
	const clients = 8
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	k, p, err := ruleKDCAndProxy(ctx, cc, up.Addr, "-read-timeout", "30s")
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()
	pid, err := findProxyPID(ctx, p.PID, cc.Bin)
	if err != nil {
		return notMeasured("locate proxy process: %v", err)
	}
	// Start before the dials. An eager reader can allocate its entire
	// buffer on accept, before the first byte arrives.
	before, err := anonymousKiB(pid)
	if err != nil {
		return err
	}
	var conns []net.Conn
	for range clients {
		c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		conns = append(conns, c)
	}
	const prefix = getStart + "X-Large: "
	part := prefix + strings.Repeat("x", headLimit-len(prefix)-4)
	for _, c := range conns {
		if _, err := io.WriteString(c, part); err != nil {
			return err
		}
	}
	// Count the memory only once the proxy has taken all eight prefixes
	// out of TCP. A fixed delay can hide a slow reader.
	for _, c := range conns {
		local := c.RemoteAddr().(*net.TCPAddr).Port
		remote := c.LocalAddr().(*net.TCPAddr).Port
		if err := waitProxyReceived(c, local, remote, 2*time.Second); err != nil {
			_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if m, readErr := ReadResponse(bufio.NewReader(c), false); readErr == nil {
				return wireFailure("premature %d before the head reached 1 MiB", m.StatusCode)
			} else if !isRuleTimeout(readErr) {
				return fmt.Errorf("connection ended below 1 MiB: %w", readErr)
			}
			return err
		}
	}
	after, err := anonymousKiB(pid)
	if err != nil {
		return err
	}
	const budget = (clients*4 + 8) * 1024
	if after-before > budget {
		return fmt.Errorf("%d unfinished requests increased anonymous memory by %d KiB, limit %d KiB", clients, after-before, budget)
	}
	// Prove none of the readers discarded the prefix or closed early.
	for _, c := range conns {
		if _, err := io.WriteString(c, "\r\n\r\n"); err != nil {
			return err
		}
		m, err := ReadResponse(bufio.NewReader(c), false)
		if err != nil {
			return err
		}
		if m.StatusCode != 200 {
			return fmt.Errorf("at 1 MiB: want 200, got %d", m.StatusCode)
		}
	}
	requests := up.Requests()
	if len(requests) != clients {
		return fmt.Errorf("want %d requests, got %d", clients, len(requests))
	}
	for _, r := range requests {
		if r.Joined("X-Large") != part[len(prefix):] {
			return errors.New("field changed at 1 MiB")
		}
	}
	return nil
}

// An implementation can accept a 1 MiB field but impose a smaller,
// independent limit on the request target. Exercise the other extreme.
func runLargeTarget(ctx context.Context, cc *CaseContext) error {
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	k, p, err := ruleKDCAndProxy(ctx, cc, up.Addr, "-read-timeout", "15s")
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()

	const start = "GET http://example.com/"
	const end = " HTTP/1.1\r\nHost: example.com\r\n\r\n"
	head := start + strings.Repeat("x", headLimit-len(start)-len(end)) + end
	m, err := sendRequestAndRead(p.Addr, "\r\n"+head)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("1 MiB head with a long request target: want 200, got %d", m.StatusCode)
	}
	if got := up.Requests(); len(got) != 1 || got[0].Target != head[len("GET "):len(head)-len(end)] {
		return errors.New("expected the whole request target exactly once")
	}
	return nil
}

// Exercise a second head on the same connection, this time for CONNECT.
func runLaterLargeConnect(ctx context.Context, cc *CaseContext) error {
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	k, p, err := ruleKDCAndProxy(ctx, cc, up.Addr, "-read-timeout", "15s")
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
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	if _, err := io.WriteString(c, getStart+"\r\n"); err != nil {
		return err
	}
	m, err := ReadResponse(br, false)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("first GET: want 200, got %d", m.StatusCode)
	}
	// TUNNEL-4 forbids even a dial caused by a refused CONNECT.
	// Exclude connections already made for the preceding GET.
	before := up.Connections()
	const prefix = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nX-Large: "
	head := prefix + strings.Repeat("x", headLimit+headSlack+1-len(prefix)-4) + "\r\n\r\n"
	if err := (headRefusal{request: head, status: 431}).exchange(c, br); err != nil {
		return err
	}
	// The accept loop can still be catching up when the client sees EOF.
	if err := sleepCtx(ctx, vectorRefusalWindow); err != nil {
		return err
	}
	if n := up.Connections(); n != before {
		return fmt.Errorf("upstream connections increased from %d to %d on a refused CONNECT", before, n)
	}
	if got := up.Requests(); len(got) != 1 || got[0].Method != "GET" {
		return errors.New("only the first GET should have reached the upstream")
	}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "limits-2-later-connect", Catalogue: "FEAT-LIMITS-2", Catches: "exempts a later CONNECT from the head budget or contacts the upstream before refusing it", Run: runLaterLargeConnect})
	registerCoded(CodedCase{ID: "limits-2-long-target", Catalogue: "FEAT-LIMITS-2", Catches: "imposes a separate request target limit within the head budget", Run: runLargeTarget})
	registerCoded(CodedCase{ID: "limits-2-large-heads", Catalogue: "FEAT-LIMITS-2", Catches: "waits for the end or accepts an excessive request line, field or aggregate", Run: runLargeHeads})
	registerCoded(CodedCase{ID: "limits-2-head-memory", Catalogue: "FEAT-LIMITS-2", Catches: "holds excessive memory for unfinished heads or loses a field at 1 MiB", Run: runHeadMemory})
	registerCoded(CodedCase{ID: "e1-te-cl", Catalogue: "STD-E1", Catches: "accepts both length signals, forwards bytes or keeps the client open", Run: refusedHeads(
		headRefusal{"chunked first", getStart + "Transfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n0\r\n\r\n", 400},
		headRefusal{"complete HEAD", "HEAD http://example.com/ HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n", 400},
		headRefusal{"length first", getStart + "Content-Length: 0\r\ntRaNsFeR-EnCoDiNg: chunked\r\n\r\n0\r\n\r\n", 400},
		headRefusal{"CONNECT", "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n", 400},
	)})
	registerCoded(CodedCase{ID: "request-bare-lf", Catalogue: "STD-E11", Catches: "accepts a bare LF in a request line, field or empty line", Run: refusedHeads(
		headRefusal{"request line", "GET http://example.com/ HTTP/1.1\nHost: example.com\r\n\r\n", 400},
		headRefusal{"field", getStart + "X-Test: yes\n\r\n", 400},
		headRefusal{"empty line", getStart + "\n", 400},
		headRefusal{"CONNECT", "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\n\r\n", 400},
	)})
}
