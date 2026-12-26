package verifier_test

import (
	"os"
	"testing"

	"github.com/andrewesweet/spnego-proxy/lab/verifier"
)

func TestBuildIsCachedAndRunnable(t *testing.T) {
	first, err := verifier.Build()
	if err != nil {
		t.Fatal(err)
	}
	second, err := verifier.Build()
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("cache path changed: %q then %q", first, second)
	}
	if st, err := os.Stat(first); err != nil || st.Size() == 0 {
		t.Fatalf("built binary missing: %v", err)
	}
}

func TestRejectsGarbageToken(t *testing.T) {
	if _, err := verifier.Verify("/nonexistent/krb5.conf", "/nonexistent/keytab", "AAAA"); err == nil {
		t.Fatal("garbage token accepted")
	}
}
