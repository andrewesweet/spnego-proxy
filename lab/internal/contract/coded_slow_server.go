package contract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// runLimits4SlowServer has a server that takes a request much later than the
// proxy begins to send it. It answers a number of requests early and leaves them
// all unread, until its kept connection has no room for the next one. So a small
// request waits there, as a large one would on a new connection.
func runLimits4SlowServer(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	runs := map[string]func() error{}
	for _, route := range []string{"upstream", "direct"} {
		runs[route] = func() error { return slowServer(ctx, cc, k, route == "direct") }
	}
	return together(runs)
}

func slowServer(ctx context.Context, cc *CaseContext, k *env.KDC, direct bool) error {
	const (
		R    = time.Second
		body = 3000
		most = 16 << 20 // more than the kernel lets one connection hold
	)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return notMeasured("start the server: %w", err)
	}
	defer ln.Close()
	conns := make(chan net.Conn, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns <- c
		}
	}()
	p, err := startRouteProxy(ctx, cc, k, direct, ln.Addr().String(), "-response-timeout", R.String())
	if err != nil {
		return err
	}
	defer p.Stop()
	client, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(25 * time.Second))
	answers := bufio.NewReader(client)
	host := "example.com"
	if direct {
		host = ln.Addr().String()
	}
	request := fmt.Sprintf("POST http://%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", host, host, body, strings.Repeat("x", body))
	send := func() error {
		if _, err := io.WriteString(client, request); err != nil {
			return fmt.Errorf("write a request: %w", err)
		}
		return nil
	}
	expect := func(want string) error {
		resp, err := ReadResponseFor(answers, false, "POST")
		if err != nil {
			return fmt.Errorf("read the answer: %w", err)
		}
		if resp.StatusCode != 200 || string(resp.Body) != want {
			return fmt.Errorf("want 200 %q, got %d with Proxy-Status %q", want, resp.StatusCode, ruleHeaderJoined(resp.Fields, "Proxy-Status"))
		}
		return nil
	}

	const early, late = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nearly", "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlate"
	var server net.Conn
	var requests *bufio.Reader
	written := func() (int64, error) { // by the proxy, on this connection
		row, err := steadySocket(ptAddrPort(server.RemoteAddr().String()), ptAddrPort(server.LocalAddr().String()))
		if err != nil || row == nil {
			return 0, err
		}
		return row.acked + row.tx, nil
	}
	// Two ordinary requests show how long one is behind the proxy. The first of a
	// connection may have a token, and the others may have none.
	var before, size int64
	for i := range 2 {
		if err := send(); err != nil {
			return err
		}
		if i == 0 {
			select {
			case server = <-conns:
			case <-time.After(5 * time.Second):
				return errors.New("the server got no request")
			}
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(25 * time.Second))
			requests = bufio.NewReader(server)
		}
		read := make(chan error, 1)
		go func() {
			_, err := ReadRequest(requests, false)
			read <- err
		}()
		select {
		case <-conns:
			return nil // Freedom: with a connection for each request there is always room
		case err := <-read:
			if errors.Is(err, io.EOF) && i > 0 {
				return nil // the same
			}
			if err != nil {
				return fmt.Errorf("read request %d: %w", i+1, err)
			}
		}
		total, err := written()
		if err != nil {
			return err
		}
		before, size = total, total-before-16 // numbers can have fewer digits later
		if _, err := io.WriteString(server, early); err != nil {
			return notMeasured("answer: %w", err)
		}
		if err := expect("early"); err != nil {
			return err
		}
	}
	unread := 0
	for ; ; unread++ {
		if err := send(); err != nil {
			return err
		}
		sent, now := time.Now(), before
		for now-before < size && time.Since(sent) < 300*time.Millisecond {
			if len(conns) > 0 {
				return nil // it does not use this connection again
			}
			if now, err = written(); err != nil {
				return err
			}
		}
		if now == 0 {
			return notMeasured("the proxy closed its connection to the server and made no other one")
		}
		if now-before < size {
			break
		}
		if before = now; before > most {
			return notMeasured("the connection to the server took %d bytes that nobody read", before)
		}
		if _, err := io.WriteString(server, early); err != nil {
			return notMeasured("answer: %w", err)
		}
		if err := expect("early"); err != nil {
			return fmt.Errorf("request %d, whose body the server did not read: %w", unread+1, err)
		}
	}

	if err := sleepCtx(ctx, R+ptTol+300*time.Millisecond); err != nil {
		return err
	}
	for range unread + 1 {
		if _, err := ReadRequest(requests, false); err != nil {
			return fmt.Errorf("the server took its requests late, but could not read them: %w", err)
		}
	}
	taken := time.Now()
	if err := sleepCtx(ctx, R/4); err != nil {
		return err
	}
	_, _ = io.WriteString(server, late)
	if err := expect("late"); err != nil {
		return fmt.Errorf("the server took a request slowly and answered %s after it had all of it, with R=%s: %w", time.Since(taken).Round(time.Millisecond), R, err)
	}
	return nil
}

func init() {
	registerCoded(CodedCase{
		ID: "limits-4-slow-server", Catalogue: "FEAT-LIMITS-4", Parallel: true,
		Catches: "counts the time in which the server takes a request towards the limit for its response",
		Run:     runLimits4SlowServer,
	})
}
