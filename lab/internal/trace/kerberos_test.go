package trace

import (
	"encoding/hex"
	"testing"
)

// The examples of RFC 3961 A.1 and RFC 3962 B.
func TestKerberosVectors(t *testing.T) {
	for _, c := range []struct {
		in   string
		size int
		want string
	}{
		{"012345", 8, "be072631276b1955"},
		{"password", 7, "78a07b6caf85fa"},
		{"Rough Consensus, and Running Code", 8, "bb6ed30870b7f0e0"},
		{"kerberos", 16, "6b65726265726f737b9b5b2b93132b93"},
	} {
		if got := hex.EncodeToString(nfold([]byte(c.in), c.size)); got != c.want {
			t.Errorf("%d-fold of %q is %s, want %s", c.size*8, c.in, got, c.want)
		}
	}
	key, err := passwordKey("X", "pass phrase equals block size")
	if err != nil || len(key) != 32 {
		t.Fatal(key, err)
	}
	code := readKDCMessage(kdcError(24, "R", "text"))
	if code.kind != "error" || code.code != 24 {
		t.Errorf("an error that was made reads as %+v", code)
	}
}
