package contract

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func init() {
	registerCoded(CodedCase{
		ID: "rule-tunnel-12-urgent", Catalogue: "FEAT-RULE-72", Parallel: true,
		Catches: "leaves the bytes behind a TCP urgent mark in the socket until a clock runs or more bytes come, or takes the mark for the end",
		Run:     runTunnel12Urgent,
	})
}

func runTunnel12Urgent(ctx context.Context, cc *CaseContext) error {
	return ptTunnel16Env(ctx, cc, func(k *env.KDC, fx *tlsFixtures) error {
		runs := map[string]func() error{}
		for _, link := range []string{"plain", "tls13", "direct"} {
			for _, dir := range []string{"to-far", "to-client"} {
				runs[link+" "+dir] = func() error { return tunnel12Urgent(ctx, cc, k, fx, link, dir) }
			}
		}
		return together(runs)
	})
}

const (
	urgentRounds = 9
	urgentLate   = 100 * time.Millisecond
	urgentLost   = 3 * time.Second // then nothing but more bytes would bring them
)

// urgentPiece is what one send(2) gives to TCP. The last octet can carry the mark.
type urgentPiece struct {
	data   []byte
	urgent bool
}

func sendPieces(conn *net.TCPConn, pieces []urgentPiece) error {
	sc, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	for _, p := range pieces {
		flags := syscall.MSG_NOSIGNAL
		if p.urgent {
			flags |= syscall.MSG_OOB
		}
		var sent error
		if err := sc.Write(func(fd uintptr) bool {
			sent = syscall.Sendto(int(fd), p.data, flags, nil)
			return sent != syscall.EAGAIN
		}); err != nil {
			return err
		}
		if sent != nil {
			return sent
		}
	}
	return nil
}

// oobInline makes an urgent octet that the proxy passes on as such visible at
// its place in the stream.
func oobInline(conn *net.TCPConn) error {
	sc, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var set error
	if err := sc.Control(func(fd uintptr) {
		set = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_OOBINLINE, 1)
	}); err != nil {
		return err
	}
	return set
}

// recordSink keeps the records that a tls13Writer makes, for sendPieces.
type recordSink struct {
	net.Conn
	record []byte
}

func (s *recordSink) Write(p []byte) (int, error) {
	s.record = slices.Clone(p)
	return len(p), nil
}

// urgentFar is the far side once the tunnel is open.
type urgentFar struct {
	raw    *net.TCPConn
	stream *ptReadStream
	writer *tls13Writer // nil on a plain link
	sink   *recordSink
}

func (f *urgentFar) seal(data string) ([]byte, error) {
	if _, err := io.WriteString(f.writer, data); err != nil {
		return nil, err
	}
	return f.sink.record, nil
}

// tunnel12Urgent sends rounds with and without a mark through one tunnel. The
// proxy is stopped while the bytes of a round arrive, so its first read finds
// the mark with bytes behind it, and nothing comes after them to wake it.
func tunnel12Urgent(ctx context.Context, cc *CaseContext, k *env.KDC, fx *tlsFixtures, link, dir string) error {
	var secrets tls13Secrets
	var tlsConf *tls.Config
	if link == "tls13" {
		tlsConf = secrets.config(ptNewTLS13Server(fx))
	}
	opened, over := make(chan *urgentFar, 1), make(chan struct{})
	srv, err := ptStartServer(tlsConf, func(pc *ptConn) {
		if err := oobInline(pc.raw); err != nil {
			pc.srv.AddVoid("SO_OOBINLINE: %v", err)
			return
		}
		f := &urgentFar{raw: pc.raw}
		br := bufio.NewReader(pc.conn)
		if link != "direct" {
			req, err := ReadRequest(br, true)
			if err != nil || req.Method != "CONNECT" {
				pc.srv.AddErr("want a CONNECT, read %+v: %v", req, err)
				return
			}
			const agreed = "HTTP/1.1 200 Connection Established\r\n\r\n"
			answer := []byte(agreed)
			if pc.isTLS {
				if f.writer, err = secrets.writer(pc.conn.(*tls.Conn), pc.raw); err != nil {
					pc.srv.AddVoid("%v", err)
					return
				}
				f.sink = &recordSink{Conn: pc.raw}
				f.writer.raw = f.sink
				if answer, err = f.seal(agreed); err != nil {
					pc.srv.AddVoid("%v", err)
					return
				}
			}
			if _, err := pc.raw.Write(answer); err != nil {
				pc.srv.AddErr("write 200: %v", err)
				return
			}
		}
		f.stream = ptStartStream(br)
		opened <- f
		<-over
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	defer close(over)

	target := "example.com:443"
	flags := []string{"-connect-ports", "*"}
	switch link {
	case "direct":
		target = srv.Addr()
		flags = append(flags, "-noproxy", "*")
	case "tls13":
		flags = append(flags, "-upstream-tls", "-upstream-ca", fx.caFile)
	}
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	c, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer c.Close()
	client := c.(*net.TCPConn)
	if err := oobInline(client); err != nil {
		return notMeasured("SO_OOBINLINE: %w", err)
	}
	resp, br, err := ptOpenTunnel(client, target)
	if err != nil {
		return errors.Join(srv.verdict(), err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	_ = client.SetDeadline(time.Time{})
	var far *urgentFar
	select {
	case far = <-opened:
	case <-time.After(ptF):
		return errors.Join(srv.verdict(), errors.New("the far side saw no open tunnel"))
	}
	sender, receiver := client, far.stream
	records := false
	if dir == "to-client" {
		sender, receiver, records = far.raw, ptStartStream(br), link == "tls13"
	}

	late := map[bool][]time.Duration{}
	seen := 0
	for i := range 2 * urgentRounds {
		marked := i%2 == 1
		before, after := fmt.Sprintf("<%d:%s", i, strings.Repeat("b", 50)), fmt.Sprintf("%s:%d>", strings.Repeat("a", 50), i)
		pieces := []urgentPiece{{data: []byte(before)}, {data: []byte("!"), urgent: marked}, {data: []byte(after)}}
		want := []string{before + "!" + after}
		if marked {
			want = append(want, before+after)
		}
		if records {
			// The mark is on the last octet of the first record.
			first, err := far.seal(before)
			if err != nil {
				return notMeasured("%w", err)
			}
			second, err := far.seal(after)
			if err != nil {
				return notMeasured("%w", err)
			}
			pieces = []urgentPiece{{data: first, urgent: marked}, {data: second}}
			want = []string{before + after}
		}
		limit := urgentLost
		if records {
			limit = ptF + ptTol // a cut may take as long as the final drain
		}
		took, got, ended, err := urgentRound(p, sender, receiver, seen, pieces, after, limit)
		if err != nil {
			return err
		}
		label := fmt.Sprintf("round %d without a mark", i+1)
		if marked {
			label = fmt.Sprintf("round %d with an urgent mark", i+1)
		}
		if ended {
			_, rerr, _ := receiver.Snapshot()
			if marked && records && ptIsReset(rerr) && strings.HasPrefix(want[0], got) {
				return nil // the octet was lost, so the TLS link failed: an abort
			}
			return fmt.Errorf("%s: the tunnel ended with %v after %s, want %s", label, rerr, rawSnippet([]byte(got), 160), rawSnippet([]byte(want[0]), 160))
		}
		if took >= limit {
			if !marked {
				return notMeasured("%s: not all of it arrived in %s", label, limit)
			}
			return fmt.Errorf("%s: %s after the proxy could read all of it, only %s had arrived, want %s", label, limit, rawSnippet([]byte(got), 160), rawSnippet([]byte(want[0]), 160))
		}
		if !slices.Contains(want, got) {
			return wireFailure("%s: got %s, want %s", label, rawSnippet([]byte(got), 160), rawSnippet([]byte(want[0]), 160))
		}
		seen += len(got)
		if took > urgentLate {
			late[marked] = append(late[marked], took.Round(time.Millisecond))
		}
	}
	return judgeUrgentDelay(late[true], late[false])
}

// judgeUrgentDelay takes the late rounds. A busy machine delays both kinds.
func judgeUrgentDelay(marked, unmarked []time.Duration) error {
	switch {
	case len(marked) <= urgentRounds/2:
		return nil
	case len(unmarked) > 1:
		return notMeasured("%d of %d rounds without a mark took more than %s", len(unmarked), urgentRounds, urgentLate)
	}
	return fmt.Errorf("the bytes behind an urgent mark took more than %s in %d of %d rounds (%v), and without a mark in %d", urgentLate, len(marked), urgentRounds, marked, len(unmarked))
}

// waitStopped waits until every thread has stopped. Linux answers EAGAIN to a
// read at an urgent mark while a signal is pending. With an edge-triggered
// epoll no event follows, and the stop would cause what the case looks for.
func waitStopped(pid int) error {
	for end := time.Now().Add(urgentLost); time.Now().Before(end); time.Sleep(200 * time.Microsecond) {
		stats, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/stat", pid))
		if err != nil {
			return notMeasured("%w", err)
		}
		stopped := len(stats) > 0
		for _, path := range stats {
			data, err := os.ReadFile(path)
			_, rest, ok := strings.Cut(string(data), ") ")
			stopped = stopped && err == nil && ok && strings.HasPrefix(rest, "T")
		}
		if stopped {
			return nil
		}
	}
	return notMeasured("the proxy did not stop in %s", urgentLost)
}

// urgentRound returns how long the proxy took from its first chance to read
// until last had arrived, and what had arrived from offset seen on.
func urgentRound(p *env.Proxy, sender *net.TCPConn, receiver *ptReadStream, seen int, pieces []urgentPiece, last string, limit time.Duration) (took time.Duration, got string, ended bool, err error) {
	if err := p.Signal(syscall.SIGSTOP); err != nil {
		return 0, "", false, notMeasured("stop the proxy: %w", err)
	}
	stopped := true
	resume := func() {
		if stopped {
			stopped = false
			_ = p.Signal(syscall.SIGCONT)
		}
	}
	defer resume()
	if err := waitStopped(p.PID); err != nil {
		return 0, "", false, err
	}
	if err := sendPieces(sender, pieces); err != nil {
		return 0, "", false, notMeasured("send: %w", err)
	}
	for end := time.Now().Add(urgentLost); ; time.Sleep(time.Millisecond) {
		pending, err := sendQueueBytes(sender)
		if err != nil {
			return 0, "", false, notMeasured("TIOCOUTQ: %w", err)
		}
		if pending == 0 {
			break
		}
		if time.Now().After(end) {
			return 0, "", false, notMeasured("the proxy's TCP did not take the bytes in %s", urgentLost)
		}
	}
	from := time.Now()
	resume()
	for {
		data, _, done := receiver.Snapshot()
		got, took = string(data[seen:]), time.Since(from)
		if strings.HasSuffix(got, last) {
			return took, got, false, nil
		}
		if done || took >= limit {
			return took, got, done, nil
		}
		time.Sleep(time.Millisecond)
	}
}
