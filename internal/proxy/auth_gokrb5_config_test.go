package proxy

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/messages"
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

func TestGrantClockSkew(t *testing.T) {
	p := newTestGokrb5TokenProvider(t)
	const skew = 5 * time.Second
	p.cfg.LibDefaults.Clockskew = skew
	now := time.Now().UTC()
	part := messages.EncKDCRepPart{AuthTime: now, EndTime: now.Add(time.Hour)}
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
