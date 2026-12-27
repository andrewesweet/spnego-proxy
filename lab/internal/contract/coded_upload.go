package contract

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// HTTP-18. An error ends the upload even when the server stops
// reading. A successful answer or a redirect alone never ends it.
func init() {
	for _, route := range []string{"direct", "upstream"} {
		for _, status := range []int{200, 302, 413} {
			registerCoded(CodedCase{ID: fmt.Sprintf("upload-%s-%d", route, status), Catalogue: "FEAT-RULE-64", Parallel: true,
				Catches: "waits for an upload before reading an error, or loses a body on an early final response",
				Run:     func(ctx context.Context, cc *CaseContext) error { return uploadTrial(ctx, cc, route, status) }})
		}
	}
}

const uploadChunk = 32 << 10
const uploadLength = 16 << 20
const shortAnswer = "upload answered"

// Keep writing even while the client reads the error. Closing the whole
// socket with unread data would turn the peer's FIN into a reset.
func uploadTrial(ctx context.Context, cc *CaseContext, route string, status int) error {
	type answer struct {
		at  time.Time
		err error
	}
	sent := make(chan answer, 1)
	received := make(chan error, 1)
	rejecting := status >= 400
	size := 256 << 10
	if rejecting {
		size = uploadLength
	}
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		_ = pc.raw.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			return
		}
		closeLine := ""
		if rejecting {
			closeLine = "Connection: close\r\n"
			// No application reads. Wait for evidence that a write is pending.
			_ = pc.raw.SetReadBuffer(16 << 10)
			if err := uploadBacklog(ctx, pc.raw); err != nil {
				sent <- answer{err: err}
				return
			}
		}
		if _, err := fmt.Fprintf(pc.conn, "HTTP/1.1 %d Answer\r\n%sContent-Length: %d\r\n\r\n%s", status, closeLine, len(shortAnswer), shortAnswer); err != nil {
			sent <- answer{err: err}
			return
		}
		at := time.Now()
		if !rejecting {
			if err := waitUploadAnswer(ctx, pc.raw); err != nil {
				sent <- answer{err: err}
				return
			}
		}
		sent <- answer{at: at}
		if rejecting {
			// A FIN may be queued behind the blocked send. Observe the sender
			// without reading upload bytes or reopening the receive window.
			here, there := pc.raw.LocalAddr().(*net.TCPAddr).Port, pc.raw.RemoteAddr().(*net.TCPAddr).Port
			for {
				peer, err := tcpSocket(there, here)
				if err != nil {
					received <- notMeasured("server close: %w", err)
					return
				}
				if peer == nil || peer.state != tcpEstablished {
					received <- nil
					break
				}
				if time.Since(at) > ptF+ptTol {
					received <- errors.New("server connection still open after 413")
					return
				}
				select {
				case <-pc.srv.closed:
					return
				case <-time.After(20 * time.Millisecond):
				}
			}
			<-pc.srv.closed
			return
		}
		received <- checkUploadBody(br, req.Fields, size)
		<-pc.srv.closed
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	host, flags := route235(route, srv.Addr())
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
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(c, "POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", host, host, size); err != nil {
		return err
	}
	block := bytes.Repeat([]byte("x"), uploadChunk)
	if _, err := c.Write(block); err != nil {
		return err
	}
	writing := make(chan answer, 1)
	finish := func() {
		for n := uploadChunk; n < size; n += uploadChunk {
			// Space out the remaining upload. A proxy may defer the reply
			// until the upload ends. No verdict depends on when it relays it.
			if !rejecting {
				time.Sleep(40 * time.Millisecond)
			}
			if _, err := c.Write(block); err != nil {
				writing <- answer{at: time.Now(), err: err}
				return
			}
		}
		writing <- answer{at: time.Now()}
	}
	if rejecting {
		go finish()
	}
	var at time.Time
	select {
	case a := <-sent:
		if a.err != nil {
			return fmt.Errorf("server setup: %w", a.err)
		}
		at = a.at
	case <-time.After(5 * time.Second):
		return notMeasured("no server opportunity for an early reply")
	case <-ctx.Done():
		return ctx.Err()
	}
	if !rejecting {
		go finish()
	}
	br := bufio.NewReader(c)
	if rejecting {
		_ = c.SetReadDeadline(at.Add(time.Second + ptTol))
	}
	m, err := ReadResponse(br, false)
	if err != nil {
		return fmt.Errorf("early %d not delivered: %w", status, err)
	}
	if err = checkUploadAnswer(m, status, time.Since(at)); err != nil {
		return err
	}
	if rejecting {
		_ = c.SetReadDeadline(at.Add(ptF + ptTol))
		if _, err = br.ReadByte(); err != io.EOF {
			return fmt.Errorf("expected clean end after 413, got %v", err)
		}
		// Do not close our end before collecting the writer. Otherwise a
		// peer that sends FIN and immediately drops unread input can pass.
		_ = c.SetWriteDeadline(at.Add(ptF + ptTol))
		done := <-writing
		if err := checkUploadDrain(done.err, done.at.Sub(at)); err != nil {
			return err
		}
		_ = c.Close()
		select {
		case err := <-received:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err = (<-writing).err; err != nil {
		return fmt.Errorf("upload cut after %d: %w", status, err)
	}
	select {
	case err = <-received:
		if err != nil {
			return fmt.Errorf("server upload after %d: %w", status, err)
		}
		return nil
	case <-time.After(5 * time.Second):
		return fmt.Errorf("server did not get full upload after %d", status)
	}
}

// Hold back the rest of the upload until the early answer is in the
// proxy TCP stack. It need not have read or forwarded the answer.
func waitUploadAnswer(ctx context.Context, c net.Conn) error {
	here, there := c.LocalAddr().(*net.TCPAddr).Port, c.RemoteAddr().(*net.TCPAddr).Port
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		own, err := tcpSocket(here, there)
		if err != nil {
			return notMeasured("sampling early answer: %w", err)
		}
		if own == nil || own.state != tcpEstablished || own.tx == 0 {
			return nil
		}
		if err := sleepCtx(ctx, 5*time.Millisecond); err != nil {
			return err
		}
	}
	return notMeasured("no acknowledgement of early answer")
}

func uploadBacklog(ctx context.Context, c net.Conn) error {
	here, there := c.LocalAddr().(*net.TCPAddr).Port, c.RemoteAddr().(*net.TCPAddr).Port
	last := int64(-1)
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		own, proxy, err := tcpRows(here, there)
		if err != nil {
			return notMeasured("sampling server queues: %w", err)
		}
		if own == nil || proxy == nil {
			return notMeasured("server socket gone before 413")
		}
		if proxy.tx > 0 && own.rx+proxy.tx == last {
			return nil
		}
		last = own.rx + proxy.tx
		if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
			return err
		}
	}
	return notMeasured("no evidence of a blocked upload")
}

func checkUploadAnswer(m *Message, status int, elapsed time.Duration) error {
	if m.StatusCode != status || string(m.Body) != shortAnswer {
		return fmt.Errorf("want complete %d, got %d with %d bytes", status, m.StatusCode, len(m.Body))
	}
	if status >= 400 && (!announcesClose(m) || elapsed > time.Second+ptTol) {
		return fmt.Errorf("early error after %s, Connection %q", elapsed, m.Joined("Connection"))
	}
	return nil
}

func checkUploadBody(br *bufio.Reader, fields []HeaderField, size int) error {
	var data []byte
	var err error
	if hasChunked(fields) {
		data, _, err = parseChunked(br)
	} else {
		n, ok, e := contentLength(fields)
		if e != nil || !ok || n != int64(size) {
			return fmt.Errorf("upload length %d, want %d", n, size)
		}
		data = make([]byte, size)
		_, err = io.ReadFull(br, data)
	}
	if err != nil {
		return err
	}
	if len(data) != size || bytes.Count(data, []byte{'x'}) != size {
		return errors.New("upload content changed")
	}
	return nil
}

func checkUploadDrain(err error, elapsed time.Duration) error {
	if err == nil {
		return nil
	}
	if elapsed < ptF-ptTol {
		return fmt.Errorf("client upload cut after %s during drain: %w", elapsed, err)
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return errors.New("client write still blocked past F and tolerance")
	}
	return nil
}
