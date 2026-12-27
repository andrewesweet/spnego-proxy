package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
	"github.com/andrewesweet/spnego-proxy/lab/internal/upstream"
)

const probeRequests = 4

// Check the result of the loop too. A marker left in a build with the
// arithmetic removed must not qualify that build for the comparison.
func checkBurns(output []byte, rounds int) error {
	want := fmt.Sprintf("lab-burn %d", burn(rounds))
	count := 0
	for line := range bytes.Lines(output) {
		if !bytes.HasPrefix(line, []byte("lab-burn ")) {
			continue
		}
		count++
		if string(bytes.TrimSpace(line)) != want {
			return fmt.Errorf("handicap returned the wrong result for %d rounds", rounds)
		}
	}
	switch count {
	case probeRequests:
		return nil
	case 0:
		return errors.New("handicap did not run on any S1 request")
	default:
		return fmt.Errorf("handicap count %d for %d S1 requests on one connection", count, probeRequests)
	}
}

// checkHandicap runs four S1 GETs on one connection through bin and verifies
// that the CPU handicap ran once per request, with LAB_CHECK_HANDICAP=1.
func checkHandicap(ctx context.Context, bin string, extraEnv map[string]string, rounds int) error {
	k, err := env.StartKDC(ctx)
	if err != nil {
		return fmt.Errorf("start KDC: %w", err)
	}
	defer func() { _ = k.Stop() }()
	up, err := upstream.Start("")
	if err != nil {
		return fmt.Errorf("start upstream: %w", err)
	}
	defer up.Close()

	proxyEnv := make(map[string]string, len(extraEnv)+1)
	for key, value := range extraEnv {
		proxyEnv[key] = value
	}
	proxyEnv["LAB_CHECK_HANDICAP"] = "1"
	p, err := env.StartProxy(env.WithEnv(ctx, proxyEnv), bin, k, up.Addr, env.Limits{Workers: 1}, "-max-conns", "0")
	if err != nil {
		return fmt.Errorf("start proxy %s: %w", bin, err)
	}
	defer func() { _ = p.Stop() }()

	conn, err := net.DialTimeout("tcp", p.Addr, 2*time.Second)
	if err != nil {
		return fmt.Errorf("dial proxy %s: %w", bin, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return fmt.Errorf("set deadline: %w", err)
	}
	br := bufio.NewReader(conn)
	for i := range probeRequests {
		if _, err := conn.Write(load.S1Request("any", 1024, uint64(1+i))); err != nil {
			return fmt.Errorf("write S1 request %d: %w", i+1, err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return fmt.Errorf("read S1 response %d: %w", i+1, err)
		}
		n, copyErr := io.Copy(io.Discard, resp.Body)
		closeErr := resp.Body.Close()
		if resp.StatusCode != http.StatusOK || n != 1024 || copyErr != nil || closeErr != nil {
			return fmt.Errorf("S1 request %d: status %d, body %d bytes, errors %v/%v",
				i+1, resp.StatusCode, n, copyErr, closeErr)
		}
	}

	if err := p.Stop(); err != nil {
		return fmt.Errorf("stop proxy %s: %w", bin, err)
	}
	return checkBurns(p.Stderr(), rounds)
}
