package proxy

import (
	"bytes"
	"encoding/base64"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

// newTestTicket returns a client, a service ticket for it, the session key and
// the service's keytab.
func newTestTicket(t testing.TB, etype int32) (*client.Client, messages.Ticket, types.EncryptionKey, *keytab.Keytab) {
	t.Helper()
	const realm, spn = "TEST.REALM", "HTTP/proxy.test"
	service := keytab.New()
	now := time.Now().UTC()
	if err := service.AddEntry(spn, realm, "service password", now, 1, etype); err != nil {
		t.Fatal(err)
	}
	cl := client.NewWithPassword("user", realm, "pass", config.New())
	ticket, key, err := messages.NewTicket(cl.Credentials.CName(), realm, types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, spn), realm,
		types.NewKrbFlags(), service, etype, 1, now, now.Add(-time.Minute), now.Add(time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return cl, ticket, key, service
}

// TestTokenMintMatchesLibrary checks that a service accepts the tokens and that
// they hold what a token from gokrb5 holds.
func TestTokenMintMatchesLibrary(t *testing.T) {
	second := time.Now().Truncate(time.Second).Add(-time.Minute)
	for name, etype := range map[string]int32{"aes128": etypeID.AES128_CTS_HMAC_SHA1_96, "aes256": etypeID.AES256_CTS_HMAC_SHA1_96} {
		t.Run(name, func(t *testing.T) {
			cl, ticket, key, service := newTestTicket(t, etype)
			mint, err := newTokenMint(cl, ticket, key)
			if err != nil || mint.library != nil {
				t.Fatalf("no mint: %v", err)
			}
			init, err := spnego.NewNegTokenInitKRB5(cl, ticket, key)
			if err != nil {
				t.Fatal(err)
			}
			want := decodeToken(t, &spnego.SPNEGOToken{Init: true, NegTokenInit: init}, key)

			seen := map[string]bool{}
			// The microseconds and the random sequence number change the
			// length of the encoded token.
			for _, micros := range []int{0, 100, 32750, 400000, 999980} {
				second = second.Add(2 * time.Second) // the replay cache is shared
				now := second.Add(time.Duration(micros) * time.Microsecond)
				for i := range 40 {
					encoded, err := mint.token(now, micros+i)
					if err != nil {
						t.Fatal(err)
					}
					if seen[encoded] {
						t.Fatal("the same token twice")
					}
					seen[encoded] = true
					raw, err := base64.StdEncoding.DecodeString(encoded)
					if err != nil {
						t.Fatal(err)
					}
					var token spnego.SPNEGOToken
					if err := token.Unmarshal(raw); err != nil {
						t.Fatal(err)
					}
					if again, err := token.Marshal(); err != nil || !bytes.Equal(again, raw) {
						t.Fatalf("not the encoding of gokrb5: %x, %x, %v", raw, again, err)
					}
					if ok, _, status := spnego.SPNEGOService(service).AcceptSecContext(&token); !ok {
						t.Fatalf("the service refuses the token: %v", status)
					}
					got := decodeToken(t, &token, key)
					a, b := got.Authenticator, want.Authenticator
					at := a.CTime.Add(time.Duration(a.Cusec) * time.Microsecond)
					if !at.Equal(now.Add(time.Duration(i)*time.Microsecond)) || a.SeqNumber < 0 || a.SeqNumber > 0x3fffffff {
						t.Errorf("time %v.%d, sequence number %d", a.CTime, a.Cusec, a.SeqNumber)
					}
					if a.AVNO != b.AVNO || a.CRealm != b.CRealm || !a.CName.Equal(b.CName) || a.Cksum.CksumType != b.Cksum.CksumType ||
						!bytes.Equal(a.Cksum.Checksum, b.Cksum.Checksum) || len(a.SubKey.KeyValue) != len(b.SubKey.KeyValue) ||
						!bytes.Equal(got.APOptions.Bytes, want.APOptions.Bytes) || types.IsFlagSet(&got.APOptions, flags.APOptionMutualRequired) ||
						!bytes.Equal(got.Ticket.EncPart.Cipher, want.Ticket.EncPart.Cipher) {
						t.Errorf("got %+v\nwant %+v", a, b)
					}
				}
			}
		})
	}
}

// decodeToken returns the AP-REQ of a token with its authenticator decrypted.
func decodeToken(t *testing.T, token *spnego.SPNEGOToken, key types.EncryptionKey) messages.APReq {
	t.Helper()
	var krb5 spnego.KRB5Token
	if err := krb5.Unmarshal(token.NegTokenInit.MechTokenBytes); err != nil {
		t.Fatal(err)
	}
	if err := krb5.APReq.DecryptAuthenticator(key); err != nil {
		t.Fatal(err)
	}
	return krb5.APReq
}

// Tokens for the other encryption types must be as good as those of gokrb5.
func TestTokenMintLeavesOtherEncryptionToLibrary(t *testing.T) {
	now := time.Now()
	for _, etype := range []int32{etypeID.RC4_HMAC, etypeID.AES128_CTS_HMAC_SHA256_128} {
		now = now.Add(time.Second) // the replay cache is shared
		cl, ticket, key, service := newTestTicket(t, etype)
		mint, err := newTokenMint(cl, ticket, key)
		if err != nil || mint.library == nil {
			t.Fatalf("type %d: not left to the library: %v", etype, err)
		}
		for i := range 3 {
			encoded, err := mint.token(now, 999_997+i)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				t.Fatal(err)
			}
			var token spnego.SPNEGOToken
			if err := token.Unmarshal(raw); err != nil {
				t.Fatal(err)
			}
			if a := decodeToken(t, &token, key).Authenticator; a.CTime.Unix() != now.Unix() || a.Cusec != 999_997+i {
				t.Errorf("type %d: time %v and %d, want %v and %d", etype, a.CTime, a.Cusec, now, 999_997+i)
			}
			if ok, _, status := spnego.SPNEGOService(service).AcceptSecContext(&token); !ok {
				t.Errorf("type %d: the service refuses the token: %v", etype, status)
			}
		}
	}
}

func BenchmarkToken(b *testing.B) {
	cl, ticket, key, _ := newTestTicket(b, etypeID.AES256_CTS_HMAC_SHA1_96)
	b.Run("mint", func(b *testing.B) {
		b.ReportAllocs()
		mint, err := newTokenMint(cl, ticket, key)
		if err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if _, err := mint.token(time.Now(), 1); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("library", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			init, err := spnego.NewNegTokenInitKRB5(cl, ticket, key)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := (&spnego.SPNEGOToken{Init: true, NegTokenInit: init}).Marshal(); err != nil {
				b.Fatal(err)
			}
		}
	})
}
