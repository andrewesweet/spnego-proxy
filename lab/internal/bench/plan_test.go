package bench

import (
	"fmt"
	"math/rand"
	"testing"
)

func TestPlanBlocksIsBalanced(t *testing.T) {
	for k, blocks := range map[int]int{1: 4, 2: 12, 3: 12, 4: 16, 5: 20, 6: 24, 7: 28, 8: 16} {
		var names []string
		for i := range k {
			names = append(names, fmt.Sprint(i))
		}
		at, after, mask := map[string]int{}, map[string]int{}, map[string]int{}
		for _, p := range planBlocks(names, blocks, rand.New(rand.NewSource(int64(k)))) {
			for pos, name := range p.Order {
				at[fmt.Sprint(name, "@", pos)]++
				if pos > 0 {
					after[p.Order[pos-1]+">"+name]++
				}
			}
			mask[fmt.Sprint(p.Order)+p.Mask]++
		}
		check := func(what string, got map[string]int, kinds int) {
			for _, n := range got {
				if len(got) != kinds || n*kinds != sum(got) {
					t.Errorf("%d entries, %s: %v is not balanced over %d kinds", k, what, got, kinds)
					return
				}
			}
		}
		check("position", at, k*k)
		check("neighbour", after, k*(k-1))
		check("mask", mask, len(mask))
	}
}

func sum(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}
