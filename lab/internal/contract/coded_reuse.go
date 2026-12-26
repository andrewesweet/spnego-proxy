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

// runUnsolicitedResponse makes the server send a second, unasked-for response
// right behind the first. RFC 9112 §9.2 forbids taking it as the answer to the
// next request. The proxy may answer that request over a new connection, with a
// 502, or by closing the client connection; it may not relay the extra bytes.
func runUnsolicitedResponse(ctx context.Context, cc *CaseContext) error {
	const extra = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPOISON"
	server := func(c net.Conn) {
		br := bufio.NewReader(c)
		for {
			req, err := ReadRequest(br, false)
			if err != nil {
				return
			}
			reply := "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond"
			if strings.Contains(req.Target, "/one") {
				reply = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst" + extra
			}
			if _, err := io.WriteString(c, reply); err != nil {
				return
			}
		}
	}
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()

	var failures []error
	for _, direct := range []bool{false, true} {
		if err := unsolicitedRoute(ctx, cc, k, server, direct); err != nil {
			route := "upstream route"
			if direct {
				route = "direct route"
			}
			failures = append(failures, fmt.Errorf("%s: %w", route, err))
		}
	}
	return errors.Join(failures...)
}

func init() {
	registerCoded(CodedCase{ID: "i3-unsolicited-response", Catalogue: "STD-I3", Parallel: true,
		Catches: "takes bytes sent after a complete response as the answer to the next request (response poisoning)",
		Run:     runUnsolicitedResponse})
}

func unsolicitedRoute(ctx context.Context, cc *CaseContext, k *env.KDC, server func(net.Conn), direct bool) error {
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

	conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	get := func(path string) (*Message, error) {
		if _, err := fmt.Fprintf(conn, "GET http://%s%s HTTP/1.1\r\nHost: %s\r\n\r\n", host, path, host); err != nil {
			return nil, err
		}
		return ReadResponse(br, false)
	}
	m, err := get("/one")
	if err != nil {
		return fmt.Errorf("first request: %w", err)
	}
	if m.StatusCode != 200 || bodyString(m) != "first" {
		return fmt.Errorf("first request: want 200 %q, got %d %q", "first", m.StatusCode, bodyString(m))
	}
	time.Sleep(50 * time.Millisecond) // let the extra bytes reach the proxy
	m, err = get("/two")
	switch {
	case err != nil:
		if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
			return fmt.Errorf("second request: no answer: %w", err)
		}
		return nil // the client connection was closed
	case m.StatusCode == 502, m.StatusCode == 200 && bodyString(m) == "second":
		return nil
	default:
		return fmt.Errorf("RFC 9112 §9.2: second request answered with %d %q, want its own response, a 502 or a close", m.StatusCode, bodyString(m))
	}
}
