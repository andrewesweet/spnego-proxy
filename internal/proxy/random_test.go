package proxy

import "testing"

func TestReadRandomFillsAll(t *testing.T) {
	var before [20]byte
	var changed [20]bool
	for range 20 { // a byte stays the same by chance in one of 256 calls
		p := before
		if err := readRandom(p[:]); err != nil {
			t.Fatal(err)
		}
		if p == before {
			t.Fatal("two reads gave the same 20 bytes")
		}
		for i := range p {
			changed[i] = changed[i] || p[i] != before[i]
		}
		before = p
	}
	for i, ok := range changed {
		if !ok {
			t.Errorf("byte %d never changes", i)
		}
	}
	if allocs := testing.AllocsPerRun(100, func() { var p [20]byte; _ = readRandom(p[:]) }); allocs > 1 {
		t.Errorf("%v allocations", allocs)
	}
}
