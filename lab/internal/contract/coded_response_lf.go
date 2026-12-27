package contract

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

func init() {
	for _, route := range []string{"upstream", "direct", "connect"} {
		registerCoded(CodedCase{ID: "response-lf-" + route, Catalogue: "STD-E11", Parallel: true,
			Catches: "rejects a bare LF in a response head or relays it to the client",
			Run:     func(ctx context.Context, cc *CaseContext) error { return responseLF(ctx, cc, route) }})
	}
}

// Change one line ending at a time, then all of them. Exercise final
// responses on their own as well as following an informational response.
func responseLF(ctx context.Context, cc *CaseContext, route string) error {
	replies := make(chan string, 1)
	srv, err := startRuleServer(func(s *ruleServer, _ int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		if _, err := ReadRequest(bufio.NewReader(c), true); err != nil {
			return
		}
		select {
		case reply := <-replies:
			_, _ = io.WriteString(c, reply)
		case <-s.Done():
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	req := testGET
	var flags []string
	up := srv.Addr()
	final := "HTTP/1.1 200 OK\r\nX-End: final\r\nContent-Length: 0\r\n\r\n"
	switch route {
	case "direct":
		flags = []string{"-noproxy", "127.0.0.1"}
		up = "127.0.0.1:1"
		req = "GET http://" + srv.Addr() + "/ HTTP/1.1\r\nHost: " + srv.Addr() + "\r\n\r\n"
	case "connect":
		req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
		final = "HTTP/1.1 200 OK\r\nX-End: final\r\n\r\n"
	}
	k, p, err := ruleKDCAndProxy(ctx, cc, up, flags...)
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()
	for _, interim := range []bool{false, true} {
		head := final
		if interim {
			head = "HTTP/1.1 103 Early Hints\r\nX-End: hints\r\n\r\n"
		}
		for _, part := range []string{"status", "field", "empty", "all"} {
			lines := strings.SplitAfter(head, "\r\n")
			for i, line := range lines {
				if part == "all" || part == "status" && i == 0 || part == "field" && i == 1 || part == "empty" && line == "\r\n" {
					lines[i] = strings.Replace(line, "\r\n", "\n", 1)
				}
			}
			reply := strings.Join(lines, "")
			if interim {
				reply += final
			}
			select {
			case replies <- reply:
			default:
				return fmt.Errorf("previous request did not reach the server")
			}
			if err := checkLFClient(ctx, p.Addr, req, interim); err != nil {
				return fmt.Errorf("bare LF in %s (interim=%t): %w", part, interim, err)
			}
		}
	}
	return nil
}

func checkLFClient(ctx context.Context, addr, req string, interim bool) error {
	c, err := dialRuleProxy(ctx, addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	if interim {
		if err := checkCRLFHead(br, 103, "hints"); err != nil {
			return err
		}
	}
	// A successful CONNECT produces the proxy's own agreement.
	if strings.HasPrefix(req, "CONNECT ") {
		return checkCRLFHead(br, 200, "")
	}
	return checkCRLFHead(br, 200, "final")
}

// ReadResponse reconstructs the line endings, so inspect the wire first.
func checkCRLFHead(br *bufio.Reader, want int, marker string) error {
	var head bytes.Buffer
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasSuffix(line, "\r\n") || strings.ContainsRune(line[:len(line)-2], '\r') {
			return fmt.Errorf("client line without proper CRLF in %d", want)
		}
		head.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	code, fields, err := parseRawResponseHead(head.Bytes())
	if err != nil {
		return err
	}
	if code != want || marker != "" && strings.Join(rawHeaderValues(fields, "X-End"), ",") != marker {
		return fmt.Errorf("want %d with X-End %q, got %d with %q", want, marker, code, rawHeaderValues(fields, "X-End"))
	}
	return nil
}
