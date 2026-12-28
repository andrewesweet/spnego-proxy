package bench

import "testing"

func TestHelperCPUs(t *testing.T) {
	for _, c := range []struct{ gen, up, scenario, wantGen, wantUp string }{
		{"", "", "S3", "8-11", "4-7"},
		{"", "", "S4", "6-11", "4-5"},
		{"1,3", "0", "S4", "1,3", "0"},
		{"9-11", "", "S4", "9-11", "4-7"}, // half a split could overlap
		{"", "4", "S4", "8-11", "4"},
	} {
		t.Setenv("LAB_GENERATOR_CPUS", c.gen)
		t.Setenv("LAB_UPSTREAM_CPUS", c.up)
		if gen, up := helperCPUs(c.scenario); gen != c.wantGen || up != c.wantUp {
			t.Errorf("%+v: got %s and %s", c, gen, up)
		}
	}
}
