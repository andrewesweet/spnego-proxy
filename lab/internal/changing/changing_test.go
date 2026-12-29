package changing

import "testing"

func TestValues(t *testing.T) {
	const n = 20000
	const first = 0x9e3779b97f4a7c16 // where the seeds of a run start
	for _, percent := range []int{0, 1, 50, 99, 100} {
		shared := string(Append(nil, first, 0)[5:])
		own, seen := 0, map[string]bool{}
		for seed := uint64(first); seed < first+n; seed++ {
			v := Append(nil, seed, percent)
			if len(v) != Size || !Matches(v, seed) {
				t.Fatalf("%d %%, seed %d: %s", percent, seed, v)
			}
			if string(v[5:]) == shared {
				continue
			}
			own++
			if seen[string(v)] {
				t.Fatalf("%s came twice", v)
			}
			seen[string(v)] = true
			if Matches(v, seed+1) {
				t.Fatalf("%s matches the next request", v)
			}
		}
		if got := float64(own) / n * 100; got < float64(percent)-1.5 || got > float64(percent)+1.5 {
			t.Errorf("%.1f %% have a value of their own, want %d", got, percent)
		}
	}
	v := Append(nil, 7, 100)
	for i := range v {
		v[i] ^= 1
		if Matches(v, 7) {
			t.Errorf("a change at %d went unnoticed", i)
		}
		v[i] ^= 1
	}
	if Matches(v[:Size-1], 7) || Matches(nil, 7) {
		t.Error("a short value matches")
	}
}

func BenchmarkAppend(b *testing.B) {
	var buf [Size]byte
	for i := range b.N {
		Append(buf[:0], uint64(i), 100)
	}
}
