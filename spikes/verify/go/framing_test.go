package verify

import (
	"math/rand"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/quick"
)

func bugFlag() bool { return os.Getenv("SPIKE_BUG") == "1" }

// propertyInput is generated from a small token vocabulary so that the spec
// boundary (chunked last, duplicate lengths, signs/whitespace/overflow) is
// reached often. testing/quick samples without shrinking.
type propertyInput struct {
	CL string
	TE string
}

var clTokens = []string{
	"0", "5", "7", "5, 5", "5, 7", "+5", "-1", " 5", "5 ", "0x5", "abc", "",
	"18446744073709551615", "18446744073709551616", "5\n5", "5\n7",
}

var teTokens = []string{
	"chunked", "gzip, chunked", "gzip", "chunked, gzip", "chunked, chunked",
	"deflate, chunked", "", " chunked ", "Chunked", "identity",
}

func (propertyInput) Generate(r *rand.Rand, _ int) reflect.Value {
	pick := func(xs []string) string {
		n := r.Intn(4)
		if n == 0 {
			return ""
		}
		parts := make([]string, n)
		for i := range parts {
			parts[i] = xs[r.Intn(len(xs))]
		}
		return strings.Join(parts, "\n")
	}
	return reflect.ValueOf(propertyInput{CL: pick(clTokens), TE: pick(teTokens)})
}

func property(cl, te string, bug bool) error {
	r := DecideEncoded(cl, te, bug)
	if msg := CheckInvariants(cl, te, r); msg != "" {
		return &propertyError{msg}
	}
	return nil
}

type propertyError struct{ msg string }

func (e *propertyError) Error() string { return e.msg }

func TestPropertyQuick(t *testing.T) {
	bug := bugFlag()
	f := func(in propertyInput) bool {
		if err := property(in.CL, in.TE, bug); err != nil {
			t.Logf("counterexample cl=%q te=%q: %v", in.CL, in.TE, err)
			return false
		}
		return true
	}
	cfg := &quick.Config{MaxCount: 2000, Rand: rand.New(rand.NewSource(1))}
	if err := quick.Check(f, cfg); err != nil {
		t.Fatal(err)
	}
}

// TestTable checks the explicit spec vectors, good and buggy.
func TestTable(t *testing.T) {
	cases := []struct {
		cl, te string
		want   Kind
	}{
		{"", "", KindNone},
		{"5", "", KindLength},
		{"5\n5", "", KindLength},
		{"5,5", "", KindLength},
		{"5, 5", "", KindInvalid},
		{"5\n7", "", KindInvalid},
		{"+5", "", KindInvalid},
		{"-1", "", KindInvalid},
		{" 5", "", KindInvalid},
		{"5 ", "", KindInvalid},
		{"18446744073709551616", "", KindInvalid},
		{"", "chunked", KindChunked},
		{"", "gzip, chunked", KindChunked},
		{"", "chunked, gzip", KindInvalid},
		{"", "chunked, chunked", KindInvalid},
		{"5", "chunked", KindInvalid},
	}
	for _, c := range cases {
		r := DecideEncoded(c.cl, c.te, false)
		if r.Kind != c.want {
			t.Errorf("Decide(cl=%q, te=%q) = %v, want %v", c.cl, c.te, r, c.want)
		}
	}
}

func FuzzFraming(f *testing.F) {
	f.Add("", "")
	f.Add("5", "")
	f.Add("5\n5", "")
	f.Add("", "chunked")
	f.Add("", "gzip, chunked")
	f.Add("5", "chunked")
	f.Add("+5", "")
	f.Add("18446744073709551615", "")
	f.Fuzz(func(t *testing.T, cl, te string) {
		if len(cl) > 256 || len(te) > 256 {
			t.Skip()
		}
		if err := property(cl, te, bugFlag()); err != nil {
			t.Fatalf("cl=%q te=%q: %v", cl, te, err)
		}
	})
}
