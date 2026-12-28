package proxy

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/messages"
)

// Simulate the library failing after a proof has left the proxy. The
// attempt must still settle, wake its waiters and charge both budgets.
func TestKDCFailureSettlesAttempt(t *testing.T) {
	kdc, _ := startLockoutKDC(t, 0)
	p := newLockoutProvider(t, kdc, writePasswordFile(t, "unused", 0o600))
	p.settings = append(p.settings, func(*client.Settings) { panic("private reply") })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := &ticketAttempt{done: make(chan struct{}), cancel: cancel, sent: true, proof: true, tgt: &heldTicket{}}
	a.tgt.part.AuthTime = time.Now()
	a.tgt.part.EndTime = time.Now().Add(time.Hour)
	p.flight = a
	p.acquire(ctx, a)
	select {
	case <-a.done:
	default:
		t.Fatal("attempt did not release waiters")
	}
	if p.flight != nil || a.refusal == nil || strings.Contains(a.refusal.Error(), "private reply") || p.service != nil {
		t.Fatal("failed exchange did not settle safely")
	}
	if p.guard.proofs != 1 || p.guard.failures != 1 || p.passwordRejected {
		t.Fatal("failed exchange changed the password guard incorrectly")
	}
}

// A library failure becomes an ordinary error for the caller, and the next
// request succeeds.
func TestKDCFailureReturnsError(t *testing.T) {
	kdc, _ := startLockoutKDC(t, 0)
	p := newLockoutProvider(t, kdc, writePasswordFile(t, kdc.Principals[testKDCUser].Password, 0o600))
	settings := p.settings
	p.settings = append(p.settings, func(*client.Settings) { panic("private reply") })
	if token, err := p.GetToken(); token != "" || err == nil || strings.Contains(err.Error(), "private reply") {
		t.Fatal("library failure did not return a safe error")
	}
	p.settings = settings
	if _, err := p.GetToken(); err != nil {
		t.Fatalf("next request failed: %v", err)
	}
}

// Exercise the same error boundary with offline reply bytes. There is
// no network or credential access in the fuzz target.
func FuzzKDCReply(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x30, 0})
	f.Fuzz(func(t *testing.T, reply []byte) {
		for _, message := range []interface{ Unmarshal([]byte) error }{
			&messages.KRBError{}, &messages.ASRep{}, &messages.TGSRep{},
		} {
			err := func() (err error) {
				defer recoverKDCReply(&err)
				return message.Unmarshal(reply)
			}()
			if len(reply) == 0 && err == nil {
				t.Fatal("accepted an empty reply")
			}
		}
	})
}
