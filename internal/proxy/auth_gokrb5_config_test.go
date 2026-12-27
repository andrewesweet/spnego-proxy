package proxy

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func writeKrb5Defaults(t *testing.T, settings string) string {
	t.Helper()
	path := writeTempKrb5Conf(t)
	conf := strings.Replace(minimalKrb5Conf, "[realms]", settings+"\n[realms]", 1)
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRejectEmptyEnctypesBeforePassword(t *testing.T) {
	for _, setting := range []string{"default_tkt_enctypes", "default_tgs_enctypes"} {
		t.Run(setting, func(t *testing.T) {
			for _, value := range []string{"", "unknown-type another-unknown"} {
				path := writeKrb5Defaults(t, setting+" = "+value)
				_, err := NewGokrb5TokenProvider("user", "TEST.REALM", path, path+".missing", "proxy.test:3128", "", false)
				if err == nil || !strings.Contains(err.Error(), setting) || !strings.Contains(err.Error(), "no supported") {
					t.Errorf("%s = %q: got %v, want a local type diagnostic before reading the password", setting, value, err)
				}
			}
		})
	}
}

func TestKerberosRequestTypeOrder(t *testing.T) {
	path := writeKrb5Defaults(t, `
 default_tkt_enctypes = unknown-type aes128-cts-hmac-sha1-96 aes256-cts-hmac-sha1-96
 default_tgs_enctypes = aes256-cts-hmac-sha1-96 unknown-type aes128-cts-hmac-sha1-96
 permitted_enctypes = aes256-cts-hmac-sha1-96`)
	p, err := NewGokrb5TokenProvider("user", "TEST.REALM", path, writePasswordFile(t, "pass", 0o600), "proxy.test:3128", "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	const aes128, aes256 = etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.AES256_CTS_HMAC_SHA1_96
	cl, ticket, key, _ := newTestTicket(t, aes256)
	defer cl.Destroy()
	name := cl.Credentials.CName()
	as, err := messages.NewASReqForTGT(p.realm, p.cfg, name)
	if err != nil {
		t.Fatal(err)
	}
	tgs, err := messages.NewTGSReq(name, p.realm, p.cfg, ticket, key, ticket.SName, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(as.ReqBody.EType, []int32{aes128, aes256}) || !slices.Equal(tgs.ReqBody.EType, []int32{aes256, aes128}) {
		t.Fatalf("AS types %v, TGS types %v", as.ReqBody.EType, tgs.ReqBody.EType)
	}
}

func TestServiceRealmMatchesHostWithoutCase(t *testing.T) {
	p := newTestGokrb5TokenProvider(t)
	p.cfg.DomainRealm[".test"] = "BASE.TEST"
	p.cfg.DomainRealm[".svc.test"] = "SERVICE.TEST"
	p.cfg.DomainRealm["proxy.svc.test"] = "EXACT.TEST"
	for host, want := range map[string]string{
		"Proxy.SVC.Test.": "EXACT.TEST",
		"other.SVC.Test":  "SERVICE.TEST",
		"other.Test":      "BASE.TEST",
	} {
		spn := types.PrincipalName{NameString: []string{"HTTP", host}}
		if got := p.serviceRealm(spn); got != want {
			t.Errorf("%s maps to %q, want %q", host, got, want)
		}
	}
}

func TestGrantClockSkew(t *testing.T) {
	p := newTestGokrb5TokenProvider(t)
	const skew = 5 * time.Second
	p.cfg.LibDefaults.Clockskew = skew
	now := time.Now().UTC()
	part := messages.EncKDCRepPart{AuthTime: now, EndTime: now.Add(time.Hour), Key: types.EncryptionKey{KeyType: 17, KeyValue: make([]byte, 16)}}
	for _, offset := range []time.Duration{-90 * time.Second, -skew - time.Second, -skew, skew, skew + time.Second, 90 * time.Second} {
		part.StartTime = now.Add(offset)
		if err := p.checkGrant(part, now); (err == nil) != (offset.Abs() <= skew) {
			t.Errorf("start offset %v with recent authentication: %v", offset, err)
		}
	}
	part.StartTime = time.Time{}
	if err := p.checkGrant(part, now); err != nil {
		t.Errorf("omitted start with recent authentication: %v", err)
	}
	part.AuthTime = now.Add(-time.Hour)
	if err := p.checkGrant(part, now); err == nil {
		t.Error("omitted start with stale authentication passed")
	}
	part.StartTime = now
	if err := p.checkGrant(part, now); err != nil {
		t.Errorf("new service ticket with old login: %v", err)
	}
	part.EndTime = now
	if err := p.checkGrant(part, now); err == nil {
		t.Error("clock skew extended an expired ticket")
	}
}
