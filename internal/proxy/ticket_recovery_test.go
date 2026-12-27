package proxy

import (
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/client"
)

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
