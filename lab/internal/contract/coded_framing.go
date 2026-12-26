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
)

// runE8ResponseTrailer checks that a chunked response with Trailer:
// X-Checksum either relays both the Trailer declaration and the announced
// trailer field, or strips both. Advertising a trailer that never arrives (or
// relaying one that was never declared) is inconsistent.
func runE8ResponseTrailer(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()

	const response = "HTTP/1.1 200 OK\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Trailer: X-Checksum\r\n" +
		"\r\n" +
		"5\r\nhello\r\n" +
		"0\r\n" +
		"X-Checksum: abc123\r\n" +
		"\r\n"
	reqCh := make(chan error, 1)
	addr, stop, err := startRawTarget(func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)
		var reqErr error
		m, err := ReadRequest(br, false)
		switch {
		case err != nil:
			reqErr = fmt.Errorf("read request: %w", err)
		case m.Method != "POST":
			reqErr = fmt.Errorf("request method: want POST, got %q", m.Method)
		case string(m.Body) != "hello":
			reqErr = fmt.Errorf("request body: want %q, got %q", "hello", string(m.Body))
		case len(m.Values("Trailer")) > 0:
			reqErr = fmt.Errorf("request Trailer header: want absent, got %q", m.Values("Trailer"))
		case len(m.TrailerValues("X-Checksum")) > 0:
			reqErr = fmt.Errorf("request X-Checksum trailer: want absent, got %q", m.TrailerValues("X-Checksum"))
		}
		reqCh <- reqErr
		_, _ = io.WriteString(c, response)
	})
	if err != nil {
		return err
	}
	defer stop()

	p, err := cc.startProxy(ctx, k, addr, nil)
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
	const request = "POST http://example.com/e8 HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Trailer: X-Checksum\r\n" +
		"\r\n" +
		"5\r\nhello\r\n" +
		"0\r\n" +
		"X-Checksum: req123\r\n" +
		"\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		return err
	}
	m, err := ReadResponseFor(bufio.NewReader(conn), false, "POST")
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	reqErr := <-reqCh
	if reqErr != nil {
		return fmt.Errorf("request: %w", reqErr)
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("status: want 200, got %d (%s)", m.StatusCode, m.StatusLine)
	}
	if string(m.Body) != "hello" {
		return fmt.Errorf("body: want %q, got %q", "hello", string(m.Body))
	}

	declared := m.Values("Trailer")
	trailerVals := m.TrailerValues("X-Checksum")
	hasDecl := len(declared) > 0
	hasTrailer := len(trailerVals) > 0
	if hasDecl != hasTrailer {
		return fmt.Errorf("STD-E8 inconsistency: Trailer declaration %q and X-Checksum trailer %q must appear together or not at all", declared, trailerVals)
	}
	if !hasDecl {
		return nil
	}
	advertises := false
	for _, v := range declared {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "X-Checksum") {
				advertises = true
			}
		}
	}
	if !advertises {
		return fmt.Errorf("Trailer header %q does not advertise X-Checksum", declared)
	}
	if len(trailerVals) != 1 || trailerVals[0] != "abc123" {
		return fmt.Errorf("X-Checksum trailer: want [abc123], got %q", trailerVals)
	}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "e8-response-trailer-consistency", Catalogue: "STD-E8",
		Catches: "advertises a Trailer declaration the client never receives, or relays a trailer that was never declared",
		Run:     runE8ResponseTrailer})
}

// runI5HTTP10Chunked answers with an HTTP/1.0 message that carries
// Transfer-Encoding. The client stays connected while the server waits for the
// end of its own connection, so a close by the client cannot hide a missing one.
func runI5HTTP10Chunked(direct bool) func(context.Context, *CaseContext) error {
	return func(ctx context.Context, cc *CaseContext) error {
		k, err := startFreshKDC(ctx)
		if err != nil {
			return err
		}
		defer k.Stop()
		serverErr := make(chan error, 1)
		addr, stop, err := startRawTarget(func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(6 * time.Second))
			br := bufio.NewReader(c)
			if _, err := ReadRequest(br, false); err != nil {
				serverErr <- fmt.Errorf("read request: %w", err)
				return
			}
			if _, err := io.WriteString(c, "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"); err != nil {
				serverErr <- fmt.Errorf("write response: %w", err)
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, err := br.ReadByte()
			var ne net.Error
			switch {
			case err == nil:
				serverErr <- errors.New("the proxy used the server connection again after an HTTP/1.0 response with Transfer-Encoding")
			case errors.As(err, &ne) && ne.Timeout():
				serverErr <- errors.New("the server connection is still open 3s after an HTTP/1.0 response with Transfer-Encoding")
			default:
				serverErr <- nil
			}
		})
		if err != nil {
			return err
		}
		defer stop()
		p, err := startRouteProxy(ctx, cc, k, direct, addr)
		if err != nil {
			return err
		}
		defer p.Stop()
		conn, err := net.DialTimeout("tcp", p.Addr, 5*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
		host := "example.com"
		if direct {
			host = addr
		}
		if _, err := fmt.Fprintf(conn, "GET http://%s/i5 HTTP/1.1\r\nHost: %s\r\n\r\n", host, host); err != nil {
			return err
		}
		m, err := ReadResponse(bufio.NewReader(conn), false)
		if err != nil {
			return fmt.Errorf("read response: %w", err)
		}
		if m.StatusCode != 502 && (m.StatusCode != 200 || string(m.Body) != "hello") {
			return fmt.Errorf("want 502, or 200 with the decoded body, got %d %q", m.StatusCode, m.Body)
		}
		return <-serverErr
	}
}

func init() {
	registerCoded(CodedCase{ID: "i5-http10-chunked-upstream", Catalogue: "STD-I5", Parallel: true,
		Catches: "keeps the server connection after an HTTP/1.0 response with Transfer-Encoding",
		Run:     runI5HTTP10Chunked(false)})
	registerCoded(CodedCase{ID: "i5-http10-chunked-direct", Catalogue: "STD-I5", Parallel: true,
		Catches: "keeps the server connection after an HTTP/1.0 response with Transfer-Encoding on the direct route",
		Run:     runI5HTTP10Chunked(true)})
}
