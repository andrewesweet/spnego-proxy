package proxy

import (
	"os"
	"strings"
	"testing"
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
