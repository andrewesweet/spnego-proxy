package contract

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"time"
)

// HTTP-18. A server refuses an upload and has not sent its whole answer yet. The
// proxy stops the upload and goes on relaying. It ends its side towards the server
// only when the answer has paused for 5 s, or for half of R if that is shorter.
//
// One server waits for that end before it sends the rest. If the proxy never ends
// its side, both wait for each other until R. The other server takes an end for a
// client that has left, and drops the rest. If the proxy ends its side at once, the
// client loses a part of the answer. Each part starts the pause again, so a server
// that sends without a pause can take longer than one.
//
// If only the end of the connection ends the answer, the proxy never ends its side.
// The last server is such a one, and drops the rest too. The client could not tell
// what is left from a whole answer.
func init() {
	for _, route := range []string{"direct", "upstream", "tls"} {
		for _, flowing := range []bool{false, true} {
			form := "stalled"
			if flowing {
				form = "flowing"
			}
			for name, catches := range map[string]string{
				"silent": "stops an upload after an error but never ends its side, and the server waits for that",
				"parts":  "ends its side towards the server at once after an error, and the server drops the rest of its answer",
				"steady": "counts the pause from the first part of the answer, and the server drops the rest of an answer that never paused",
				"open":   "ends its side after a pause in an answer that only the end of the connection ends, so a cut answer looks whole",
			} {
				registerCoded(CodedCase{ID: fmt.Sprintf("upload-refused-%s-%s-%s", name, route, form), Catalogue: "FEAT-RULE-64", Parallel: true,
					Catches: catches,
					Run: func(ctx context.Context, cc *CaseContext) error {
						return uploadRefused(ctx, cc, route, flowing, name)
					}})
			}
		}
	}
}

// refusedLength is more than a proxy can send during a case. Once the whole request has
// left there is nothing to stop, and the proxy has no reason to end its side.
const refusedLength = 1 << 40

// refusal is what the server saw. It is complete when done is closed.
type refusal struct {
	began    chan time.Time // when the first part of the answer left
	done     chan struct{}
	ended    error         // how the request ended
	after    time.Duration // and how long after the first part
	finished bool          // all parts had left by then
}

func uploadRefused(ctx context.Context, cc *CaseContext, route string, flowing bool, kind string) error {
	const R = 4 * time.Second // so the pause is 2 s
	limit := 3500 * time.Millisecond
	if kind == "open" || kind == "steady" { // both send for 3 s
		limit = refusalPause + time.Second + ptTol // HTTP-18 allows one second
	}
	var conf *tls.Config
	var tlsFlags []string
	if route == "tls" {
		fx, err := newTLSFixtures()
		if err != nil {
			return err
		}
		// On TLS 1.2 a server that reads the end has to close at once.
		conf = &tls.Config{Certificates: []tls.Certificate{fx.goodCert}, MinVersion: tls.VersionTLS13}
		tlsFlags = []string{"-upstream-tls", "-upstream-ca", fx.caFile}
	}
	seen := &refusal{began: make(chan time.Time, 1), done: make(chan struct{})}
	srv, err := ptStartServer(conf, func(pc *ptConn) {
		_ = pc.raw.SetDeadline(time.Now().Add(R + 5*time.Second))
		br := bufio.NewReader(pc.conn)
		if _, err := ReadRequest(br, true); err != nil {
			return
		}
		if flowing && sleepCtx(ctx, 500*time.Millisecond) != nil {
			return
		}
		refuseUpload(pc, br, seen, kind)
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	host, flags := route235(route, srv.Addr())
	flags = append(append(flags, tlsFlags...), "-response-timeout", R.String())
	p, err := cc.startProxy(ctx, cc.KDC, srv.Addr(), nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	c, err := dialRuleProxy(ctx, p.Addr, 4*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(R + 5*time.Second))
	block := bytes.Repeat([]byte("x"), 8<<10)
	if _, err := fmt.Fprintf(c, "POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", host, host, refusedLength, block); err != nil {
		return err
	}
	if flowing {
		go func() { // it stops when the connection closes
			for n := len(block); n < refusedLength; n += len(block) {
				if _, err := c.Write(block); err != nil {
					return
				}
			}
		}()
	}
	var at time.Time
	select {
	case at = <-seen.began:
	case <-time.After(5 * time.Second):
		return fmt.Errorf("the server got no request, or could not answer it")
	case <-ctx.Done():
		return ctx.Err()
	}
	_ = c.SetReadDeadline(at.Add(limit))
	answer, err := ReadResponse(bufio.NewReader(c), false)
	server := "the server has not read the end of the request"
	select {
	case <-seen.done:
		server = fmt.Sprintf("the server read the end of the request %s after the first part (%v), all parts sent before: %t", seen.after.Round(time.Millisecond), seen.ended, seen.finished)
	default:
	}
	if err != nil {
		return fmt.Errorf("%s after the first part of a 413 the client has no whole answer, with R=%s: %w; %s",
			time.Since(at).Round(time.Millisecond), R, err, server)
	}
	if answer.StatusCode != 413 || string(answer.Body) != "refused" {
		return fmt.Errorf("want 413 %q, got %d %s with Proxy-Status %q; %s", "refused", answer.StatusCode, rawSnippet(answer.Body, 64), ruleHeaderJoined(answer.Fields, "Proxy-Status"), server)
	}
	return nil
}

// refusalPause is longer than the pause after which a proxy may end its side, and
// shorter than R.
const refusalPause = 3 * time.Second

// refuseUpload answers and reads the request to its end. A silent server sends the
// rest of its answer after that end. The others close when the end comes first.
func refuseUpload(pc *ptConn, br *bufio.Reader, seen *refusal, kind string) {
	head, first, rest, gap := "HTTP/1.1 413 Content Too Large\r\nContent-Length: 7\r\n\r\n", "ref", []string(nil), 500*time.Millisecond
	switch kind {
	case "parts":
		first, rest = "re", []string{"fu", "se", "d"}
	case "steady": // its pauses are short, and all of it takes longer than one pause may
		first, rest = "r", []string{"e", "f", "u", "s", "e", "d"}
	case "open":
		head, rest, gap = "HTTP/1.1 413 Content Too Large\r\n\r\n", []string{"used"}, refusalPause
	}
	at := time.Now()
	if _, err := io.WriteString(pc.conn, head+first); err != nil {
		return
	}
	seen.began <- at
	end := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, br)
		end <- err
	}()
	for _, part := range rest {
		select {
		case seen.ended = <-end:
			seen.after = time.Since(at)
			close(seen.done)
			_ = pc.conn.Close() // the client seems to have left
			return
		case <-time.After(gap):
		}
		if _, err := io.WriteString(pc.conn, part); err != nil {
			return
		}
	}
	if kind == "open" {
		_ = pc.conn.Close()
		return
	}
	seen.ended = <-end
	seen.after, seen.finished = time.Since(at), kind != "silent"
	close(seen.done)
	if kind == "silent" && !isRuleTimeout(seen.ended) {
		_, _ = io.WriteString(pc.conn, "used")
	}
	_ = pc.conn.Close()
}
