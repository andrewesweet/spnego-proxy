package main

import (
	"os"
	"testing"
)

func TestPrivateByHandIsRefused(t *testing.T) {
	here, err := os.Readlink(ownNet)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(netEnv, "private")
	for outside, allowed := range map[string]bool{"": false, here: false, "net:[1]": true} {
		t.Setenv(outsideEnv, outside)
		if err := ownNamespace(); (err == nil) != allowed {
			t.Errorf("outside %q: %v", outside, err)
		}
	}
	t.Setenv(outsideEnv, "")
	if code, done := isolate([]string{"bench"}); code != 1 || !done {
		t.Errorf("isolate went on with code %d, done %t", code, done)
	}
}
