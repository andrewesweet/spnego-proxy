package stats

import (
	"math"
	"slices"
	"strconv"
	"testing"
)

func TestPlannedMetrics(t *testing.T) {
	var samples []Sample
	for i := range 8 {
		a := map[string]float64{"alpha": 2, "beta": 1, "other": 1}
		if i < 5 {
			a["beta"] = 2
		}
		if i < 6 {
			a["other"] = 2
		}
		samples = append(samples,
			Sample{Block: strconv.Itoa(i), Contestant: "a", Metrics: a},
			Sample{Block: strconv.Itoa(i), Contestant: "b", Metrics: map[string]float64{"alpha": 1, "beta": 1, "other": 1}})
	}
	for _, tc := range []struct {
		names        []string
		alpha, other float64
	}{
		{nil, 3.0 / 128, 1.0 / 16},
		{[]string{"alpha", "beta"}, 2.0 / 128, math.NaN()},
	} {
		c, err := Compare(samples, Options{Resamples: 200, NamedMetrics: tc.names})
		if err != nil {
			t.Fatal(err)
		}
		if len(c.Results) != 3 {
			t.Fatalf("lost results: %v", c.Results)
		}
		a, b, u := c.Results[0], c.Results[1], c.Results[2]
		if a.PValue != 1.0/128 || a.HolmP != tc.alpha || b.HolmP != 1.0/16 || u.PValue != 1.0/32 ||
			!(u.HolmP == tc.other || math.IsNaN(u.HolmP) && math.IsNaN(tc.other)) {
			t.Errorf("family %v: %+v", tc.names, c.Results)
		}
	}
	for _, names := range [][]string{{"alpha", "missing"}, {"alpha", "alpha"}} {
		if _, err := Compare(samples, Options{NamedMetrics: names}); err == nil {
			t.Errorf("accepted %v", names)
		}
	}
}

func TestPlannedMissingPairs(t *testing.T) {
	var samples []Sample
	for i := range 8 {
		a := 1.0
		if i < 4 {
			a = 2
		}
		for name, v := range map[string]float64{"a": a, "b": 1, "c": 0} {
			if name == "c" && i >= 5 {
				continue
			}
			samples = append(samples, Sample{Block: strconv.Itoa(i), Contestant: name, Metrics: map[string]float64{"m": v, "other": v}})
		}
	}
	c, err := Compare(samples, Options{Resamples: 200, NamedMetrics: []string{"m"}, Plan: map[string][]string{"m": {"0", "1", "2", "3", "4", "5", "6", "7"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Results) != 6 {
		t.Fatalf("lost results: %v", c.Results)
	}
	for _, r := range c.Results {
		switch {
		case r.Metric == "other":
			if !math.IsNaN(r.HolmP) || r.Verdict == WIN {
				t.Errorf("unplanned win or correction: %+v", r)
			}
		case r.Pair[1] == "c":
			if r.Blocks != 5 || r.PValue != 1 || r.HolmP != 1 || r.Verdict != INCONCLUSIVE || r.Winner != "" {
				t.Errorf("incomplete pair: %+v", r)
			}
		case r.PValue != 1.0/8 || r.HolmP != 3.0/8:
			t.Errorf("wrong adjustment: %+v", r)
		}
	}
}

func TestOrderOfBlocksDoesNotMoveTheInterval(t *testing.T) {
	var samples []Sample
	var plan []string
	for i := range 12 {
		id := strconv.Itoa(i)
		plan = append(plan, id)
		samples = append(samples,
			Sample{Block: id, Contestant: "a", Metrics: map[string]float64{"m": 1 + float64(i*i)/100}},
			Sample{Block: id, Contestant: "b", Metrics: map[string]float64{"m": 1}})
	}
	compare := func() Result {
		c, err := Compare(samples, Options{Resamples: 25, Seed: 7, Plan: map[string][]string{"m": plan}})
		if err != nil {
			t.Fatal(err)
		}
		return c.Results[0]
	}
	first := compare()
	slices.Reverse(plan)
	slices.Reverse(samples)
	if second := compare(); second.CILow != first.CILow || second.CIHigh != first.CIHigh {
		t.Errorf("another order gives %g to %g, want %g to %g", second.CILow, second.CIHigh, first.CILow, first.CIHigh)
	}
	if plan[0] != "11" {
		t.Error("Compare changed the caller's plan")
	}
}
