package proxy

import (
	"encoding/base64"
	"sync"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

func TestAttemptWorksOnItsOwnCopyOfTheTicket(t *testing.T) {
	p := newTestGokrb5TokenProvider(t)
	held := &heldTicket{part: messages.EncKDCRepPart{EndTime: time.Now().Add(time.Hour)}}
	p.mu.Lock()
	p.tgt = held
	a := p.startAttempt(time.Now(), false)
	if a.tgt == nil || a.tgt == held {
		t.Error("the attempt changes the ticket that others read")
	}
	p.mu.Unlock()
	<-a.done
}

func TestTokensOfOneTicketAtTheSameTime(t *testing.T) {
	const clients, each = 8, 50
	p := newTestGokrb5TokenProvider(t)
	cl, ticket, key, _ := newTestTicket(t, etypeID.AES256_CTS_HMAC_SHA1_96)
	mint, err := newTokenMint(cl, ticket, key)
	if err != nil {
		t.Fatal(err)
	}
	valid := messages.EncKDCRepPart{EndTime: time.Now().Add(time.Hour)}
	p.tgt = &heldTicket{part: valid}
	p.service = &serviceTicket{heldTicket: heldTicket{part: valid}, mint: mint}
	tokens := make(chan string, clients*each)
	var wg sync.WaitGroup
	for range clients {
		wg.Go(func() {
			for range each {
				g, err := p.grant(t.Context(), nil)
				if err != nil {
					t.Error(err)
				}
				tokens <- g.token
			}
		})
	}
	wg.Wait()
	close(tokens)
	for encoded := range tokens {
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		var token spnego.SPNEGOToken
		if err := token.Unmarshal(raw); err != nil {
			t.Fatal(err)
		}
		decodeToken(t, &token, key)
	}
}

func TestLoginChecksThePasswordThatItIsAboutToSend(t *testing.T) {
	kdc, _ := startLockoutKDC(t, 0)
	p := newLockoutProvider(t, kdc, writePasswordFile(t, "rejected", 0o600))
	address, _ := startPasswordRejectingKDC(t, kdc)
	p.cfg.Realms[0].KDC = []string{address}
	p.passwordRejected, p.rejectedFingerprint = true, p.passwordFingerprint([]byte("rejected"))
	a := new(ticketAttempt)
	if err := p.login(t.Context(), a); err == nil || !a.sent || a.proof {
		t.Errorf("sent %t, with the rejected password %t, %v", a.sent, a.proof, err)
	}
}
