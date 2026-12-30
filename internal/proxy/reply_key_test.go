package proxy

import (
	"sync/atomic"
	"testing"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func TestKeyOfTheProofOpensTheReply(t *testing.T) {
	const aes256, aes128 = etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96
	name := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "user")
	password := credentials.NewFromPrincipalName(name, "TEST.EXAMPLE").WithPassword("secret")
	key := func(etype int32, salt byte) types.EncryptionKey {
		k, _, err := crypto.GetKeyFromPassword("secret", name, "TEST.EXAMPLE"+string(salt), etype, nil)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	for _, tc := range []struct {
		name         string
		proof, reply types.EncryptionKey
		version      int
		reuse        bool
	}{
		{"the same key", key(aes256, 'a'), key(aes256, 'a'), 0, true},
		{"the same key with a version", key(aes256, 'a'), key(aes256, 'a'), 300, true},
		{"another salt", key(aes256, 'a'), key(aes256, 'b'), 0, false},
		{"another type", key(aes256, 'a'), key(aes128, 'a'), 0, false},
		{"no proof", types.EncryptionKey{}, key(aes256, 'a'), 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			part, err := crypto.GetEncryptedData([]byte("a reply"), tc.reply, keyusage.AS_REP_ENCPART, tc.version)
			if err != nil {
				t.Fatal(err)
			}
			rep := &messages.ASRep{KDCRepFields: messages.KDCRepFields{CName: name, CRealm: "TEST.EXAMPLE", EncPart: part}}
			got := replyCredentials(rep, tc.proof, password)
			if !tc.reuse {
				if got != password {
					t.Error("the reply does not go to the password")
				}
				return
			}
			if got.HasPassword() || !got.HasKeytab() {
				t.Fatal("the key is derived once more")
			}
			found, _, err := got.Keytab().GetEncryptionKey(rep.CName, rep.CRealm, rep.EncPart.KVNO, rep.EncPart.EType)
			if err != nil || string(found.KeyValue) != string(tc.proof.KeyValue) {
				t.Errorf("gokrb5 finds no key: %v", err)
			}
		})
	}
}

func TestLoginOpensTheReplyWithTheKeyOfTheProof(t *testing.T) {
	kdc, _ := startLockoutKDC(t, 0)
	p := newLockoutProvider(t, kdc, writePasswordFile(t, kdc.Principals[testKDCUser].Password, 0o600))
	hint := func(salt string) types.PADataSequence {
		info, err := asn1.Marshal(types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: salt}})
		if err != nil {
			t.Fatal(err)
		}
		return types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: info}}
	}
	challenge := messages.NewKRBError(kdc.SName, kdc.Realm, errorcode.KDC_ERR_PREAUTH_REQUIRED, "")
	var err error
	if challenge.EData, err = asn1.Marshal(hint(kdc.Realm + testKDCUser)); err != nil {
		t.Fatal(err)
	}
	first, err := challenge.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	otherSalt := hint("another salt")
	var logins atomic.Int32
	p.cfg.Realms[0].KDC = []string{startRewritingKDC(t, p.cfg.Realms[0].KDC[0], func(request, reply []byte) ([]byte, error) {
		var envelope asn1.RawValue
		if _, err := asn1.Unmarshal(request, &envelope); err != nil || envelope.Tag != msgtype.KRB_AS_REQ {
			return reply, err
		}
		if logins.Add(1) == 1 {
			return first, nil
		}
		var rep messages.ASRep
		if err := rep.Unmarshal(reply); err != nil {
			return nil, err
		}
		rep.PAData = otherSalt
		return rep.Marshal()
	})}
	if _, err := p.GetToken(); err != nil {
		t.Fatalf("the reply opens with the key of the proof, but the login fails: %v", err)
	}
	if got := logins.Load(); got != 2 {
		t.Errorf("%d login requests, want one without and one with a proof", got)
	}
}
