package contract

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	lateAnswer = 1 << 20
	lateLimit  = 5 * time.Second
)

func init() {
	for _, route := range []string{"direct", "upstream", "tls"} {
		for shape, catches := range map[string]string{
			"pipelined":     "does not read the next request before the client has taken the last answer",
			"early-length":  "stops an upload until the client has taken an early answer with a Content-Length",
			"early-chunked": "stops an upload until the client has taken an early chunked answer",
		} {
			for _, form := range []string{"flowing", "paused"} {
				registerCoded(CodedCase{ID: fmt.Sprintf("late-reader-%s-%s-%s", shape, route, form), Catalogue: "FEAT-RULE-73", Parallel: true,
					Catches: catches,
					Run: func(ctx context.Context, cc *CaseContext) error {
						return lateReader(ctx, cc, route, shape, form == "paused")
					}})
			}
		}
	}
}

func lateReader(ctx context.Context, cc *CaseContext, route, shape string, paused bool) error {
	if err := roomForAnswer(); err != nil {
		return err
	}
	var conf *tls.Config
	var flags []string
	if route == "tls" {
		fx, err := newTLSFixtures()
		if err != nil {
			return err
		}
		conf = &tls.Config{Certificates: []tls.Certificate{fx.goodCert}, MinVersion: tls.VersionTLS13}
		flags = []string{"-upstream-tls", "-upstream-ca", fx.caFile}
	}
	received := make(chan error, 1)
	srv, err := ptStartServer(conf, func(pc *ptConn) { serveLateReader(pc, shape, received) })
	if err != nil {
		return err
	}
	defer srv.Close()
	host, more := route235(route, srv.Addr())
	p, err := cc.startProxy(ctx, cc.KDC, srv.Addr(), nil, append(flags, more...)...)
	if err != nil {
		return err
	}
	defer p.Stop()
	c, err := dialRuleProxy(ctx, p.Addr, 4*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()

	post := fmt.Appendf(nil, "POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", host, host, uploadLength)
	first := len(post) + 8<<10
	if shape == "pipelined" {
		get := fmt.Appendf(nil, "GET http://%s/answer HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
		post, first = append(get, post...), len(get)
	}
	post = append(post, bytes.Repeat([]byte("x"), uploadLength)...)
	_ = c.SetWriteDeadline(time.Now().Add(lateLimit))
	if _, err := c.Write(post[:first]); err != nil {
		return err
	}
	if paused {
		if err := waitForAnswer(ctx, c); err != nil {
			return err
		}
	}
	_ = c.SetWriteDeadline(time.Now().Add(lateLimit))
	if n, err := c.Write(post[first:]); err != nil {
		return explainStuck(c, post, first+n, err)
	}

	_ = c.SetReadDeadline(time.Now().Add(lateLimit))
	br := bufio.NewReaderSize(c, 64<<10)
	m, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("the first answer: %w", err)
	}
	if m.StatusCode != 200 || !bytes.Equal(m.Body, answerForLateReader()) {
		return fmt.Errorf("want 200 with the %d bytes of the answer, got %d with %d bytes", lateAnswer, m.StatusCode, len(m.Body))
	}
	if shape == "pipelined" {
		if announcesClose(m) {
			return nil
		}
		if m, err = ReadResponse(br, false); err != nil {
			return fmt.Errorf("the answer to the upload: %w", err)
		}
		if m.StatusCode != 200 || string(m.Body) != shortAnswer {
			return fmt.Errorf("want 200 %q for the upload, got %d %s", shortAnswer, m.StatusCode, rawSnippet(m.Body, 64))
		}
	}
	select {
	case err := <-received:
		return err
	case <-time.After(lateLimit):
		return errors.New("the server did not get the whole upload")
	case <-ctx.Done():
		return ctx.Err()
	}
}

var answerForLateReader = sync.OnceValue(func() []byte {
	return bytes.Repeat([]byte("0123456789abcde\n"), lateAnswer/16)
})

func serveLateReader(pc *ptConn, shape string, received chan<- error) {
	_ = pc.raw.SetDeadline(time.Now().Add(4 * lateLimit))
	answer := append(fmt.Appendf(nil, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", lateAnswer), answerForLateReader()...)
	if shape == "early-chunked" {
		answer = []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
		for chunk := range slices.Chunk(answerForLateReader(), 32<<10) {
			answer = append(append(fmt.Appendf(answer, "%x\r\n", len(chunk)), chunk...), "\r\n"...)
		}
		answer = append(answer, "0\r\n\r\n"...)
	}
	br := bufio.NewReaderSize(pc.conn, 64<<10)
	for {
		req, err := ReadRequest(br, true)
		if err != nil {
			return
		}
		if req.Method == "GET" {
			if _, err := pc.conn.Write(answer); err != nil {
				return
			}
			continue
		}
		answered := make(chan error, 1)
		if shape != "pipelined" {
			go func() {
				_, err := pc.conn.Write(answer)
				answered <- err
			}()
		}
		if err := checkUploadBody(br, req.Fields, uploadLength); err != nil {
			received <- fmt.Errorf("the upload at the server: %w", err)
			return
		}
		received <- nil
		if shape == "pipelined" {
			_, err := fmt.Fprintf(pc.conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(shortAnswer), shortAnswer)
			answered <- err
		}
		if <-answered != nil {
			return
		}
	}
}

// Without a proxy the answer must fit between a server and a client that does not read, or the case asks for too much.
var roomForAnswer = sync.OnceValue(func() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return notMeasured("room for the answer: %w", err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return notMeasured("room for the answer: %w", err)
	}
	defer func() { _ = client.Close() }()
	server, err := ln.Accept()
	if err != nil {
		return notMeasured("room for the answer: %w", err)
	}
	defer func() { _ = server.Close() }()
	_ = server.SetWriteDeadline(time.Now().Add(lateLimit))
	if n, err := server.Write(answerForLateReader()); err != nil {
		return notMeasured("a client that does not read takes only %d of %d bytes on this host: %w", n, lateAnswer, err)
	}
	return nil
})

// A proxy may keep an early answer back until the upload is over, so no answer is no error.
func waitForAnswer(ctx context.Context, c net.Conn) error {
	here, there := c.LocalAddr().(*net.TCPAddr).Port, c.RemoteAddr().(*net.TCPAddr).Port
	held, since := int64(0), time.Now()
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); {
		own, err := tcpSocket(here, there)
		if err != nil {
			return notMeasured("sampling the client: %w", err)
		}
		if own == nil {
			return errors.New("the client connection ended before the upload")
		}
		if own.rx != held {
			held, since = own.rx, time.Now()
		}
		if held > 0 && time.Since(since) > 300*time.Millisecond {
			return nil
		}
		if err := sleepCtx(ctx, 20*time.Millisecond); err != nil {
			return err
		}
	}
	return nil
}

func explainStuck(c net.Conn, post []byte, sent int, err error) error {
	if !isRuleTimeout(err) {
		return fmt.Errorf("the client connection ended after %d of %d bytes: %w", sent, len(post), err)
	}
	stuck := fmt.Errorf("a client that reads only after its upload got rid of %d of %d bytes in %s, and then nothing moved", sent, len(post), lateLimit)
	_ = c.SetDeadline(time.Now().Add(lateLimit))
	go func() { _, _ = io.Copy(io.Discard, c) }()
	if _, err := c.Write(post[sent:]); err != nil {
		return fmt.Errorf("%w, not even when it read", stuck)
	}
	return fmt.Errorf("%w until it read", stuck)
}
