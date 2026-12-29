package proxy

import (
	"testing"

	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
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
