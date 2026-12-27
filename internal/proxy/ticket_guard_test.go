package proxy

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
)

func TestServiceTicketDoesNotWaitForRefresh(t *testing.T) {
	kdc, as := startLockoutKDC(t, 0)
	password := writePasswordFile(t, kdc.Principals[testKDCUser].Password, 0o600)
	p := newLockoutProvider(t, kdc, password)
	first, err := p.grant(t.Context(), nil)
	if err != nil || !first.waited {
		t.Fatalf("initial acquisition: waited %t, %v", first.waited, err)
	}
	// A request that has already waited once retries from the held ticket.
	second, err := p.grant(t.Context(), &first)
	if err != nil || second.token == first.token || second.generation != first.generation || second.waited {
		t.Fatalf("retry from held ticket: waited %t, %v", second.waited, err)
	}
	address, paused, release := startDelayedKDC(t, kdc.TCPListener.Addr().String(), msgtype.KRB_TGS_REQ)
	p.cfg.Realms[0].KDC = []string{address}
	p.rejected(second)
	select {
	case <-paused:
	case <-time.After(2 * time.Second):
		t.Fatal("no request-driven refresh")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	cached, err := p.grant(ctx, nil)
	if err != nil || cached.token == second.token || cached.generation != second.generation || cached.waited {
		t.Fatalf("held service during refresh: waited %t, %v", cached.waited, err)
	}
	cancel()
	if _, err := p.grant(ctx, &cached); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled CONNECT: %v", err)
	}
	close(release)
	next, err := p.grant(t.Context(), &cached)
	if err != nil || next.generation == first.generation || next.token == cached.token || as.count() != 1 {
		t.Fatalf("refresh after caller left: generation %d, logins %d, %v", next.generation, as.count(), err)
	}
}

func TestPasswordGuardPrecedence(t *testing.T) {
	kdc, as := startLockoutKDC(t, 0)
	file := writePasswordFile(t, "rejected", 0o600)
	p := newLockoutProvider(t, kdc, file)
	p.SetPasswordLimits(1, time.Minute)
	cb := NewCircuitBreakerTokenProvider(p, 1, 10*time.Second)
	address, requests := startPasswordRejectingKDC(t, kdc)
	p.cfg.Realms[0].KDC = []string{address}
	check := func(status int) *proxyError {
		t.Helper()
		_, err := cb.GetToken()
		if err == nil {
			t.Fatal("unexpected token")
		}
		pe := tokenErrorToProxyError(err)
		if pe.statusCode != status {
			t.Fatalf("status %d, want %d (%v)", pe.statusCode, status, err)
		}
		if status == 500 && (!pe.retryAt.IsZero() || pe.errorType != "proxy_configuration_error") {
			t.Fatalf("configuration refusal: %+v", pe)
		}
		return pe
	}
	check(http.StatusInternalServerError)
	if len(requests) != 2 || p.guard.proofs != 1 {
		t.Fatalf("messages %d, proofs %d", len(requests), p.guard.proofs)
	}
	p.cfg.Realms[0].KDC = []string{kdc.TCPListener.Addr().String()}
	if err := os.WriteFile(file, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pe := check(http.StatusServiceUnavailable); !pe.retryAt.Equal(p.guard.clearProofs) {
		t.Fatalf("retry deadline %v, want longer proof pause %v", pe.retryAt, p.guard.clearProofs)
	}
	if err := os.WriteFile(file, []byte("rejected\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(http.StatusInternalServerError)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	check(http.StatusInternalServerError)
	if as.count() != 0 {
		t.Fatalf("sent %d barred logins", as.count())
	}
}

func TestCloseDropsHeldTickets(t *testing.T) {
	kdc, _ := startLockoutKDC(t, 0)
	p := newLockoutProvider(t, kdc, writePasswordFile(t, kdc.Principals[testKDCUser].Password, 0o600))
	if _, err := p.GetToken(); err != nil || p.service == nil || p.tgt == nil {
		t.Fatalf("initial login: %v", err)
	}
	p.rejectPassword(p.passwordFingerprint([]byte("sample")))
	if err := p.Close(); err != nil || p.service != nil || p.tgt != nil || p.rejectWarnTicker != nil {
		t.Fatalf("Close did not release the cached tickets and ticker: %v", err)
	}
	var cred *CredentialError
	if _, err := p.GetToken(); !errors.As(err, &cred) {
		t.Errorf("closed provider: %v", err)
	}
}

func TestKDCDiscoverySharesAttemptDeadline(t *testing.T) {
	kdc, _ := startLockoutKDC(t, 0)
	p := newLockoutProvider(t, kdc, writePasswordFile(t, "unused", 0o600))
	p.cfg.LibDefaults.DNSLookupKDC = true
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if n, _, err := p.kdcs(ctx, p.realm); err != nil || n != 1 {
		t.Fatalf("configured server should need no DNS: %d, %v", n, err)
	}
	p.cfg.Realms[0].KDC = nil
	if _, _, err := p.kdcs(ctx, p.realm); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled SRV lookup: %v", err)
	}
}
