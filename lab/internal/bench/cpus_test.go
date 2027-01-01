package bench

import (
	"strings"
	"testing"
)

func TestChooseHelperCPUs(t *testing.T) {
	for _, c := range []struct {
		online, gen, up string
		want            helperCPUs
		refused         string
	}{
		{online: "0-11", want: helperCPUs{"8-11", "4-7", "6-11", "4-5", false}},
		{online: "0-31", want: helperCPUs{"8-11", "4-7", "6-11", "4-5", false}},
		{online: "0-7", want: helperCPUs{"6-7", "4-5", "5-7", "4", false}},
		{online: "0-6", want: helperCPUs{"5-6", "4", "5-6", "4", false}},
		{online: "0-5", want: helperCPUs{"5", "4", "5", "4", false}},
		{online: "0-4,6,8-9", want: helperCPUs{"8-9", "4,6", "6,8-9", "4", false}},
		{online: "0-4", refused: "only 0-4"},
		{online: "0-3", refused: "both LAB_GENERATOR_CPUS and LAB_UPSTREAM_CPUS"},
		{online: "0-3", gen: "1", refused: "both LAB_GENERATOR_CPUS and LAB_UPSTREAM_CPUS"},
		{online: "0-3", gen: "1,3", up: "0", want: helperCPUs{"1,3", "0", "1,3", "0", true}},
		{online: "0-11", gen: "9-11", want: helperCPUs{"9-11", "4-7", "9-11", "4-7", true}},
		{online: "0-11", up: "4", want: helperCPUs{"8-11", "4", "8-11", "4", true}},
		{online: "0-7", gen: "8-11", up: "4-7", refused: "LAB_GENERATOR_CPUS: the list 8-11 has the CPU 8, but this machine has only 0-7"},
		{online: "0-7", up: "four", refused: "is not a list of CPUs"},
	} {
		online, err := parseCPUs(c.online)
		if err != nil {
			t.Fatal(err)
		}
		got, err := chooseHelperCPUs(online, c.gen, c.up)
		if c.refused != "" {
			if err == nil || !strings.Contains(err.Error(), c.refused) {
				t.Errorf("%+v: got %+v and %v", c, got, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%+v: got %+v and %v", c, got, err)
		}
	}
}

func TestTheSendingSideGetsMostCPUs(t *testing.T) {
	free, named := helperCPUs{"8-11", "4-7", "6-11", "4-5", false}, helperCPUs{"9-11", "4-7", "9-11", "4-7", true}
	for scenario, want := range map[string][2]string{
		"S1": {"8-11", "4-7"}, "S3down": {"8-11", "4-7"}, "S4both": {"8-11", "4-7"},
		"S4": {"6-11", "4-5"}, "S4up": {"6-11", "4-5"}, "S4down": {"4-5", "6-11"},
	} {
		if gen, up := free.split(scenario); gen != want[0] || up != want[1] {
			t.Errorf("%s: generator %s, upstream %s, want %v", scenario, gen, up, want)
		}
		if gen, up := named.split(scenario); gen != "9-11" || up != "4-7" {
			t.Errorf("%s: generator %s, upstream %s, and the user named 9-11 and 4-7", scenario, gen, up)
		}
	}
	three, err := chooseHelperCPUs([]int{0, 1, 2, 3, 4, 5, 6}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if gen, up := three.split("S4down"); gen != "4" || up != "5-6" {
		t.Errorf("S4down with three helper CPUs: generator %s, upstream %s", gen, up)
	}
}
