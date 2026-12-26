package contract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"
)

// lingerLimit is generous: proxies commonly read on for 0.5 s to 2 s.
const lingerLimit = 10 * time.Second

// runEndlessClient sends a request that earns an error answer and never stops
// sending. A proxy that reads on until the client is done would never close.
func runEndlessClient(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	// A port that was just released, so nothing listens on it.
	dead, stop, err := startRawTarget(func(net.Conn) {})
	if err != nil {
		return err
	}
	stop()
	p, err := cc.startProxy(ctx, k, dead, nil, "-noproxy", "*")
	if err != nil {
		return err
	}
	defer p.Stop()

	// Large writes without a pause: the proxy must always find more data to read.
	chunk := strings.Repeat("x", 64<<10)
	kinds := []struct {
		name, request, more string
		status              int
	}{
		{"malformed request", "NONSENSE\r\n\r\n", chunk, 400},
		{"upload to a dead target", "POST http://" + dead + "/ HTTP/1.1\r\nHost: " + dead + "\r\nTransfer-Encoding: chunked\r\n\r\n",
			"10000\r\n" + chunk + "\r\n", 502},
	}
	results := make(chan error, len(kinds))
	for _, kind := range kinds {
		go func() {
			if err := endlessClient(p.Addr, kind.request, kind.more, kind.status); err != nil {
				results <- fmt.Errorf("%s: %w", kind.name, err)
				return
			}
			results <- nil
		}()
	}
	var failures []error
	for range kinds {
		failures = append(failures, <-results)
	}
	return errors.Join(failures...)
}

func endlessClient(addr, request, more string, status int) error {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(request)); err != nil {
		return err
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			if _, err := conn.Write([]byte(more)); err != nil {
				return
			}
		}
	}()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	m, err := ReadResponse(bufio.NewReader(conn), false)
	// A proxy that closes at once causes a reset, which can cost the client the
	// answer. The writer may take the reset, and then the reader sees EOF. This
	// rule is only about the end of the connection, so both are a pass.
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("no answer: %w", err)
	}
	if m.StatusCode != status {
		return fmt.Errorf("want %d, got %d", status, m.StatusCode)
	}
	select {
	case <-stopped:
		return nil
	case <-time.After(lingerLimit):
		return fmt.Errorf("RFC 9112 §9.6: %v after the %d the proxy still takes data on the connection", lingerLimit, status)
	}
}

func init() {
	registerCoded(CodedCase{ID: "limits-5-endless-client", Catalogue: "FEAT-LIMITS-5", Parallel: true,
		Catches: "reads on without a limit after an error answer, so one client can hold a connection slot for ever",
		Run:     runEndlessClient})
}
