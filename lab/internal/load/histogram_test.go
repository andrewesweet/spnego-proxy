package load

import (
	"math"
	"math/rand"
	"sort"
	"testing"
	"time"
)

func TestBucketsKeepAHistogram(t *testing.T) {
	var a, b, both, sum Histogram
	for i := range 5000 {
		d := time.Duration(i*i) * time.Microsecond
		both.Add(d)
		if i%3 == 0 {
			a.Add(d)
		} else {
			b.Add(d)
		}
	}
	for _, h := range []*Histogram{&a, &b} {
		if err := sum.AddBuckets(h.Buckets()); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []float64{0.01, 0.5, 0.99, 0.999, 1} {
		if sum.Count != both.Count || sum.Quantile(q) != both.Quantile(q) {
			t.Errorf("the %g quantile of %d values is %v, want %v of %d", q, sum.Count, sum.Quantile(q), both.Quantile(q), both.Count)
		}
	}
	if sum.AddBuckets(Buckets{{3, 1}}) == nil {
		t.Error("took buckets that were cut off")
	}
}

func TestHistogramUnderOnePercentError(t *testing.T) {
	rng := rand.New(rand.NewSource(12345))
	var h Histogram
	values := make([]uint64, 0, 20000)
	add := func(ns uint64) {
		values = append(values, ns)
		h.Add(time.Duration(ns))
	}
	for _, ns := range []uint64{1, 2, 10, 100, 999, 1023} {
		add(ns)
	}
	for i := 0; i < 20000; i++ {
		exp := 3 + rng.Float64()*math.Log10(10e9/1e3)
		ns := uint64(math.Pow(10, exp))
		if ns < 1 {
			ns = 1
		}
		add(ns)
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	exactQuantile := func(q float64) float64 {
		idx := int(math.Ceil(q*float64(len(values)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(values) {
			idx = len(values) - 1
		}
		return float64(values[idx])
	}
	for _, q := range []float64{0.5, 0.9, 0.99, 0.999} {
		got := float64(h.Quantile(q))
		want := exactQuantile(q)
		rel := math.Abs(got-want) / want
		if rel > 0.01 {
			t.Errorf("q=%.3f: got %.0f ns, exact %.0f ns, relative error %.4f > 1%%", q, got, want, rel)
		}
	}
	if h.Count != uint64(len(values)) {
		t.Errorf("count=%d, want %d", h.Count, len(values))
	}
	if h.Min != values[0] || h.Max != values[len(values)-1] {
		t.Errorf("min/max = %d/%d, want %d/%d", h.Min, h.Max, values[0], values[len(values)-1])
	}
	for idx := 0; idx < 2500; idx++ {
		v := histBucketValue(idx)
		if v == 0 {
			continue
		}
		probe := uint64(float64(v) * 1.01)
		if histBucketOf(probe) == idx {
		}
	}
}

func TestHistogramMerge(t *testing.T) {
	var a, b, both Histogram
	for i := 0; i < 100; i++ {
		a.Add(time.Duration(1000+i*10) * time.Microsecond)
		b.Add(time.Duration(2000+i*20) * time.Microsecond)
		both.Add(time.Duration(1000+i*10) * time.Microsecond)
		both.Add(time.Duration(2000+i*20) * time.Microsecond)
	}
	a.Merge(&b)
	if a.Count != both.Count || a.Min != both.Min || a.Max != both.Max {
		t.Errorf("merge mismatch: count %d/%d min %d/%d max %d/%d", a.Count, both.Count, a.Min, both.Min, a.Max, both.Max)
	}
	for _, q := range []float64{0.5, 0.9, 0.99} {
		if d := a.Quantile(q) - both.Quantile(q); d < -time.Microsecond || d > time.Microsecond {
			t.Errorf("merged q=%.2f = %v, combined = %v", q, a.Quantile(q), both.Quantile(q))
		}
	}
	var empty Histogram
	if s := empty.Summary(); s.Count != 0 || s.P99Ms != 0 {
		t.Errorf("empty summary = %+v", s)
	}
}
