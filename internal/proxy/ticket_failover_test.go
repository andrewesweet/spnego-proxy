package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// TestBreakerTripsOnConnectionRefusedWithDueTGTAndMissingPassword pins
// BREAKER-8: a due but still usable TGT with no service ticket attempts a TGS
// exchange even when the password is missing. A refused KDC connection is a
// KDC failure and must count toward opening the breaker.
func TestBreakerTripsOnConnectionRefusedWithDueTGTAndMissingPassword(t *testing.T) {
	kdc, _ := startLockoutKDC(t, 0)
	pwFile := writePasswordFile(t, kdc.Principals[testKDCUser].Password, 0o600)
	p := newLockoutProvider(t, kdc, pwFile)
	cb := NewCircuitBreakerTokenProvider(p, CBConsecutiveFailures, CBTimeout)

	if _, err := cb.GetToken(); err != nil {
		t.Fatalf("initial GetToken: %v", err)
	}

	p.mu.Lock()
	p.service = nil
	now := time.Now()
	p.tgt.part.AuthTime = now.Add(-time.Hour)
	p.tgt.part.EndTime = now.Add(5 * time.Minute)
	tgtUsable := p.tgt.usable(now)
	tgtDue := p.tgt.due(now)
	p.mu.Unlock()
	if !tgtUsable || !tgtDue {
		t.Fatalf("setup ticket usable=%t due=%t, want usable and due", tgtUsable, tgtDue)
	}
	if err := os.Remove(pwFile); err != nil {
		t.Fatalf("remove password file: %v", err)
	}
	p.cfg.Realms[0].KDC = []string{closedLoopbackAddress(t)}

	for i := range int(CBConsecutiveFailures) {
		_, err := cb.GetToken()
		if err == nil {
			t.Fatalf("GetToken %d: expected KDC connection failure", i+1)
		}
		if strings.Contains(err.Error(), "circuit breaker open") {
			t.Fatalf("breaker opened after %d failures, want %d", i+1, CBConsecutiveFailures)
		}
	}
	if got := p.guard.failures; got != uint32(CBConsecutiveFailures) {
		t.Fatalf("breaker failures = %d, want %d", got, CBConsecutiveFailures)
	}

	_, err := cb.GetToken()
	if err == nil || !strings.Contains(err.Error(), "circuit breaker open") {
		t.Fatalf("expected breaker to open after %d KDC connection failures, got: %v", CBConsecutiveFailures, err)
	}
}

func closedLoopbackAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for closed KDC address: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close KDC listener: %v", err)
	}
	return addr
}

// TestSendKDCProofFreeFailsOverFromSilentServer pins that a proof-free KDC
// request moves to the next server when the first accepts the connection and
// then stays silent, and remembers the answering server for later requests.
func TestSendKDCProofFreeFailsOverFromSilentServer(t *testing.T) {
	silentAddr, silentRequests := startLoopbackKDCServer(t, nil)
	healthyReply := []byte("healthy-kdc-reply")
	healthyAddr, healthyRequests := startLoopbackKDCServer(t, healthyReply)

	p := &Gokrb5TokenProvider{realm: "EXAMPLE.TEST"}
	t.Cleanup(func() { _ = p.Close() })

	wire := []byte("proof-free-kdc-request")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	a := &ticketAttempt{}
	reply, err := p.sendKDC(ctx, a, p.realm, []string{silentAddr, healthyAddr}, wire, false)
	if err != nil {
		t.Fatalf("sendKDC failover: %v", err)
	}
	if string(reply) != string(healthyReply) {
		t.Errorf("sendKDC reply = %q, want %q", reply, healthyReply)
	}
	if got := waitForLoopbackKDCRequest(t, silentRequests); string(got) != string(wire) {
		t.Errorf("silent server received %q, want %q", got, wire)
	}
	if got := waitForLoopbackKDCRequest(t, healthyRequests); string(got) != string(wire) {
		t.Errorf("healthy server received %q, want %q", got, wire)
	}
	if !a.sent {
		t.Error("sendKDC did not record that the request was sent")
	}
	if a.proof {
		t.Error("proof-free sendKDC marked the attempt as a proof")
	}

	// The server that last answered should be tried first on the next request.
	secondWire := []byte("second-proof-free-kdc-request")
	secondCtx, cancelSecond := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancelSecond()
	second := a
	start := time.Now()
	reply, err = p.sendKDC(secondCtx, second, p.realm, []string{silentAddr, healthyAddr}, secondWire, false)
	if err != nil {
		t.Fatalf("second sendKDC: %v", err)
	}
	if string(reply) != string(healthyReply) {
		t.Errorf("second sendKDC reply = %q, want %q", reply, healthyReply)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("second sendKDC took %v; it did not prefer the last answering KDC", elapsed)
	}
	if got := waitForLoopbackKDCRequest(t, healthyRequests); string(got) != string(secondWire) {
		t.Errorf("healthy server received second %q, want %q", got, secondWire)
	}
	select {
	case got := <-silentRequests:
		t.Errorf("silent server received second request %q; it should have been skipped", got)
	default:
	}
	if second.proof {
		t.Error("second proof-free sendKDC marked the attempt as a proof")
	}
}

// startLoopbackKDCServer starts a TCP listener that reads one framed KDC
// request per connection. A nil reply leaves the connection open and silent.
func startLoopbackKDCServer(t *testing.T, reply []byte) (string, <-chan []byte) {
	t.Helper()
	requests := make(chan []byte, 8)
	s := startRawTCPServer(t, func(conn net.Conn) {
		wire, err := readLoopbackKDCRequest(conn)
		if err != nil {
			return
		}
		requests <- wire
		if reply == nil {
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		_ = writeLoopbackKDCReply(conn, reply)
	})
	return s.Addr(), requests
}

func readLoopbackKDCRequest(conn net.Conn) ([]byte, error) {
	var size uint32
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	if size > 1<<24 {
		return nil, errors.New("oversized loopback KDC request")
	}
	wire := make([]byte, size)
	if _, err := io.ReadFull(conn, wire); err != nil {
		return nil, err
	}
	return wire, nil
}

func writeLoopbackKDCReply(conn net.Conn, reply []byte) error {
	if len(reply) > 1<<24 {
		return errors.New("oversize reply")
	}
	if err := binary.Write(conn, binary.BigEndian, uint32(len(reply))); err != nil { //nolint:gosec // limited to 16 MiB above
		return err
	}
	_, err := conn.Write(reply)
	return err
}

func waitForLoopbackKDCRequest(t *testing.T, requests <-chan []byte) []byte {
	t.Helper()
	select {
	case wire := <-requests:
		return wire
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for loopback KDC request")
		return nil
	}
}
