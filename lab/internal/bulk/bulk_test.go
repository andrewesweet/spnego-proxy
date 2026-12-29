package bulk

import (
	"bytes"
	"testing"
)

func TestStream(t *testing.T) {
	const size = 5*4096 + 1234
	s := NewStream(3, 4096)
	var all bytes.Buffer
	if err := new(Writer).Write(&all, []byte("head"), &s, 0, size); err != nil {
		t.Fatal(err)
	}
	sent, ok := bytes.CutPrefix(all.Bytes(), []byte("head"))
	if !ok || len(sent) != size {
		t.Fatalf("wrote %d bytes", all.Len())
	}
	if Seed(sent) != 3 {
		t.Fatalf("seed %d", Seed(sent))
	}
	for _, cut := range []int{1, 7, 15, 16, 17, 4095, 4096, 4097, size} {
		for off := 0; off < size; off += cut {
			if !s.Matches(sent[off:min(off+cut, size)], int64(off)) {
				t.Fatalf("pieces of %d: no match at %d", cut, off)
			}
		}
	}
	for i := range sent {
		sent[i] ^= 0x10
		from := max(0, i-20)
		if s.Matches(sent[from:min(i+20, size)], int64(from)) {
			t.Fatalf("a changed byte at %d went unnoticed", i)
		}
		sent[i] ^= 0x10
	}
	if s.Matches(sent[4096:], 0) || s.Matches(sent[1:], 0) {
		t.Fatal("bytes from another place match")
	}
	other := NewStream(4, 4096)
	if other.Matches(sent, 0) {
		t.Fatal("bytes of another stream match")
	}
	if Proof(3, size) == Proof(4, size) || Proof(3, size) == Proof(3, size+1) {
		t.Fatal("two bodies have one proof")
	}
}

func TestLongerPoolStartsTheSame(t *testing.T) {
	short, long := make([]byte, 1000), make([]byte, 4001)
	Fill(short, 7)
	Fill(long, 7)
	if !bytes.HasPrefix(long, short) {
		t.Fatal("a stream would change when the pool grows")
	}
}
