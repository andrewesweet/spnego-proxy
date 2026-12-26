package contract

import "testing"

func TestEveryRequiredRuleIsInOneSlice(t *testing.T) {
	cat, err := LoadCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	slices, err := LoadSlices()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, s := range slices {
		for _, id := range s.IDs {
			seen[id]++
			if e, ok := cat.ByID[id]; !ok || e.Priority != "P0" || e.Gate == "open" {
				t.Errorf("slice %s: %s is not a required rule", s.Name, id)
			}
		}
	}
	for _, e := range cat.Entries {
		if e.Priority == "P0" && e.Gate != "open" && seen[e.ID] != 1 {
			t.Errorf("%s is in %d slices, want 1", e.ID, seen[e.ID])
		}
	}
}

func TestIDsThroughKeepsEarlierSlices(t *testing.T) {
	cat, err := LoadCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	a, err := cat.IDsThrough("a", "wire")
	if err != nil {
		t.Fatal(err)
	}
	b, err := cat.IDsThrough("b", "wire")
	if err != nil {
		t.Fatal(err)
	}
	if len(a) == 0 || len(b) <= len(a) || b[0] != a[0] {
		t.Errorf("a has %d ids and b %d; b must extend a", len(a), len(b))
	}
	if _, err := cat.IDsThrough("z", "wire"); err == nil {
		t.Error("an unknown slice was accepted")
	}
}
