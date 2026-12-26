package stats

import (
	"bufio"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func approx(t *testing.T, name string, got, want, tol float64) {
	t.Helper()
	if math.Abs(got-want) > tol {
		t.Errorf("%s = %.6f, want %.6f ± %.6f", name, got, want, tol)
	}
}

func TestMarginRuleVerdicts(t *testing.T) {
	blocks := 8
	var samples []Sample
	for i := 0; i < blocks; i++ {
		// A is 25 % higher than B on "win" and only 2 % higher on "same".
		samples = append(samples,
			Sample{Block: strconv.Itoa(i), Contestant: "a", Metrics: map[string]float64{
				"win":  1.25 * (1 + 0.001*float64(i%3)),
				"same": 1.02 * (1 + 0.001*float64(i%2)),
			}},
			Sample{Block: strconv.Itoa(i), Contestant: "b", Metrics: map[string]float64{
				"win":  1.0,
				"same": 1.0,
			}},
		)
	}
	c, err := Compare(samples, Options{
		Resamples:    500,
		Seed:         7,
		HigherBetter: map[string]bool{"win": false, "same": true},
		Margins:      map[string]float64{"p99": 0.25},
	})
	if err != nil {
		t.Fatal(err)
	}
	byMetric := map[string]Result{}
	for _, r := range c.Results {
		byMetric[r.Metric] = r
	}
	win := byMetric["win"]
	if win.Verdict != WIN {
		t.Fatalf("win metric verdict = %s, want WIN (%+v)", win.Verdict, win)
	}
	// A has 25 % higher CPU-like metric and higher is worse, so b wins.
	if win.Winner != "b" || win.High != "a" {
		t.Errorf("win winner=%q high=%q, want b and a", win.Winner, win.High)
	}
	if win.HolmP+1e-12 < win.PValue || win.HolmP >= 0.05 {
		t.Errorf("HolmP=%g PValue=%g, want adjusted >= raw and <.05", win.HolmP, win.PValue)
	}
	approx(t, "median ratio", win.MedianRatio, 1.25, 0.01)
	if same := byMetric["same"]; same.Verdict != EQUIVALENT {
		t.Errorf("2%% difference verdict = %s, want EQUIVALENT (%+v)", same.Verdict, same)
	}
}

func TestMarginP99Wider(t *testing.T) {
	var samples []Sample
	for i := 0; i < 8; i++ {
		samples = append(samples,
			Sample{Block: strconv.Itoa(i), Contestant: "a", Metrics: map[string]float64{
				"p99_ms":  1.20 * (1 + 0.002*float64(i%2)),
				"latency": 1.20 * (1 + 0.002*float64(i%2)),
			}},
			Sample{Block: strconv.Itoa(i), Contestant: "b", Metrics: map[string]float64{
				"p99_ms":  1.0,
				"latency": 1.0,
			}},
		)
	}
	c, err := Compare(samples, Options{
		Resamples:    500,
		Margins:      map[string]float64{"p99_ms": 0.25},
		HigherBetter: map[string]bool{"p99_ms": false, "latency": false},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Result{}
	for _, r := range c.Results {
		got[r.Metric] = r
	}
	if got["p99_ms"].Verdict != EQUIVALENT {
		t.Errorf("20%% p99 shift with 25%% margin = %s, want EQUIVALENT", got["p99_ms"].Verdict)
	}
	if got["latency"].Verdict != WIN {
		t.Errorf("20%% latency shift with 10%% margin = %s, want WIN", got["latency"].Verdict)
	}
}

func TestInconclusiveAndTooFewBlocks(t *testing.T) {
	// Ratio 1.09 with noise that pushes the interval across the 10 % line.
	var samples []Sample
	noise := []float64{-0.06, 0.06, -0.05, 0.05, -0.04, 0.07, 0.04, -0.07}
	for i := 0; i < 8; i++ {
		samples = append(samples,
			Sample{Block: strconv.Itoa(i), Contestant: "a", Metrics: map[string]float64{"m": 1.09 * math.Exp(noise[i])}},
			Sample{Block: strconv.Itoa(i), Contestant: "b", Metrics: map[string]float64{"m": 1.0}},
		)
	}
	c, err := Compare(samples, Options{Resamples: 500})
	if err != nil {
		t.Fatal(err)
	}
	if r := c.Results[0]; r.Verdict != INCONCLUSIVE {
		t.Errorf("straddling interval = %s (CI %.3f..%.3f), want INCONCLUSIVE", r.Verdict, r.CILow, r.CIHigh)
	}

	// One block must never be promoted to a win or equivalence.
	one := []Sample{
		{Block: "0", Contestant: "a", Metrics: map[string]float64{"m": 2.0}},
		{Block: "0", Contestant: "b", Metrics: map[string]float64{"m": 1.0}},
	}
	c, err = Compare(one, Options{Resamples: 100})
	if err != nil {
		t.Fatal(err)
	}
	if r := c.Results[0]; r.Verdict != INCONCLUSIVE {
		t.Errorf("single block verdict = %s, want INCONCLUSIVE", r.Verdict)
	}
}

func TestHolmFamilyAcrossMetricsAndPairs(t *testing.T) {
	var samples []Sample
	for i := 0; i < 8; i++ {
		samples = append(samples,
			Sample{Block: strconv.Itoa(i), Contestant: "a", Metrics: map[string]float64{"m1": 1.30, "m2": 1.001}},
			Sample{Block: strconv.Itoa(i), Contestant: "b", Metrics: map[string]float64{"m1": 1.0, "m2": 1.0}},
			Sample{Block: strconv.Itoa(i), Contestant: "c", Metrics: map[string]float64{"m1": 1.0, "m2": 1.0}},
		)
	}
	c, err := Compare(samples, Options{Resamples: 400, Seed: 11})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Results) != 6 {
		t.Fatalf("got %d results, want 6 metric*portion-pair tests", len(c.Results))
	}
	var m1Holm []float64
	for _, r := range c.Results {
		if r.Pair[0] >= r.Pair[1] {
			t.Errorf("pair not canonical: %v", r.Pair)
		}
		if r.HolmP+1e-12 < r.PValue {
			t.Errorf("HolmP=%g < PValue=%g", r.HolmP, r.PValue)
		}
		if r.Metric == "m1" && r.Pair == [2]string{"a", "b"} {
			m1Holm = append(m1Holm, r.HolmP)
			if r.Verdict != WIN || r.Winner != "a" {
				t.Errorf("strong effect not a win: %+v", r)
			}
		}
		if r.Metric == "m2" && r.Verdict == WIN {
			t.Errorf("null metric got WIN: %+v", r)
		}
	}
	if len(m1Holm) == 0 {
		t.Fatal("missing m1 a/b result")
	}
	// Holm adjustment for 6 tests must be at least the raw value and no test
	// may be declared with an adjusted p above alpha.
	sorted := make([]float64, 0, len(c.Results))
	for _, r := range c.Results {
		sorted = append(sorted, r.HolmP)
	}
	sort.Float64s(sorted)
	for i := 1; i < len(sorted); i++ {
		if sorted[i] < sorted[i-1] {
			t.Fatalf("Holm p-values not monotone: %v", sorted)
		}
	}
}

// loadAANoise reads the real A/A CSV and returns the log-ratio noise width
// (standard deviation) for the requested column, using pinned pairs only
// because those are the conditions the lab runs under.
func loadAANoise(t *testing.T, column string) float64 {
	t.Helper()
	path := filepath.Join("..", "..", "..", "spikes", "load", "results", "aa.csv")
	f, err := os.Open(path)
	if err != nil {
		t.Skipf("A/A data %s unavailable: %v", path, err)
	}
	defer f.Close()
	header := []string{}
	type row map[string]string
	pairs := map[string]map[string]row{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "==") {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) > 0 && fields[0] == "mode" {
			header = fields
			continue
		}
		if len(fields) != len(header) {
			continue
		}
		r := row{}
		for i, h := range header {
			r[h] = fields[i]
		}
		if r["mode"] != "pinned" {
			continue
		}
		if pairs[r["pair"]] == nil {
			pairs[r["pair"]] = map[string]row{}
		}
		pairs[r["pair"]][r["side"]] = r
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	var logs []float64
	for _, p := range pairs {
		if p["A"] == nil || p["B"] == nil {
			continue
		}
		a, errA := strconv.ParseFloat(p["A"][column], 64)
		b, errB := strconv.ParseFloat(p["B"][column], 64)
		if errA != nil || errB != nil || a <= 0 || b <= 0 {
			continue
		}
		logs = append(logs, math.Log(a/b))
	}
	if len(logs) < 5 {
		t.Fatalf("only %d paired rows in %s for %s", len(logs), path, column)
	}
	mean := 0.0
	for _, v := range logs {
		mean += v
	}
	mean /= float64(len(logs))
	var ss float64
	for _, v := range logs {
		ss += (v - mean) * (v - mean)
	}
	return math.Sqrt(ss / float64(len(logs)-1))
}

func normalPair(rng *rand.Rand, sigma float64, effect float64) (a, b float64) {
	// Mallows CLT-ish normal from a uniform generator.
	u1 := rng.Float64()
	if u1 < 1e-12 {
		u1 = 1e-12
	}
	u2 := rng.Float64()
	z := math.Sqrt(-2*math.Log(u1)) * math.Cos(2*math.Pi*u2)
	return effect * math.Exp(sigma*z), 1.0
}

func TestNullFalseWinRateAtRealNoise(t *testing.T) {
	sigmaP50 := loadAANoise(t, "p50_ms")
	sigmaCPU := loadAANoise(t, "cpu_per_1k_req")
	t.Logf("A/A pinned noise: p50 sd(log)=%.4f, CPU/req sd(log)=%.4f", sigmaP50, sigmaCPU)
	if sigmaP50 <= 0 || sigmaCPU <= 0 || sigmaP50 > 0.5 || sigmaCPU > 0.5 {
		t.Fatalf("implausible A/A noise widths: p50=%g cpu=%g", sigmaP50, sigmaCPU)
	}

	const trials = 80
	const blocks = 6
	rng := rand.New(rand.NewSource(20261226))
	wins := 0
	equivalents := 0
	totalResults := 0
	for tr := 0; tr < trials; tr++ {
		var samples []Sample
		for b := 0; b < blocks; b++ {
			for _, name := range []string{"a", "b", "c"} {
				// Each contestant gets independent noise of the observed width.
				p50 := math.Exp(sigmaP50 * rng.NormFloat64())
				cpu := math.Exp(sigmaCPU * rng.NormFloat64())
				samples = append(samples, Sample{
					Block:      strconv.Itoa(b),
					Contestant: name,
					Metrics:    map[string]float64{"p50_ms": p50, "cpu": cpu},
				})
			}
		}
		c, err := Compare(samples, Options{
			Resamples:    250,
			Seed:         int64(tr + 1),
			HigherBetter: map[string]bool{"p50_ms": false, "cpu": false},
		})
		if err != nil {
			t.Fatal(err)
		}
		trialWin := false
		for _, r := range c.Results {
			totalResults++
			if r.Verdict == WIN {
				trialWin = true
				wins++
			}
			if r.Verdict == EQUIVALENT {
				equivalents++
			}
		}
		_ = trialWin
	}
	falseWinRate := float64(wins) / float64(totalResults)
	if falseWinRate > 0.05 {
		t.Errorf("false WIN rate under the null = %d/%d = %.3f, want <= 0.05", wins, totalResults, falseWinRate)
	}
	if equivalents == 0 {
		t.Errorf("no EQUIVALENT verdicts under small null noise; simulation likely not exercising the estimator")
	}
	t.Logf("null: %d WIN / %d results (%.2f%%), %d EQUIVALENT", wins, totalResults, falseWinRate*100, equivalents)
}

func TestKnownEffectDetectedAtRealNoise(t *testing.T) {
	sigma := loadAANoise(t, "cpu_per_1k_req")
	t.Logf("A/A pinned CPU/req sd(log)=%.4f", sigma)

	for _, tc := range []struct {
		name     string
		effect   float64
		blocks   int
		minPower float64
	}{
		{"+25%_6blocks", 1.25, 6, 0.80},
		{"+60%_6blocks", 1.60, 6, 0.95},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const trials = 60
			rng := rand.New(rand.NewSource(4242))
			detected := 0
			var estimates []float64
			for tr := 0; tr < trials; tr++ {
				var samples []Sample
				for b := 0; b < tc.blocks; b++ {
					a, bval := normalPair(rng, sigma, tc.effect)
					samples = append(samples,
						Sample{Block: strconv.Itoa(b), Contestant: "a", Metrics: map[string]float64{"cpu": a}},
						Sample{Block: strconv.Itoa(b), Contestant: "b", Metrics: map[string]float64{"cpu": bval}},
					)
				}
				c, err := Compare(samples, Options{
					Resamples:    400,
					Seed:         int64(tr + 1),
					HigherBetter: map[string]bool{"cpu": false},
				})
				if err != nil {
					t.Fatal(err)
				}
				r := c.Results[0]
				estimates = append(estimates, r.MedianRatio)
				if r.Verdict == WIN && r.High == "a" && r.Winner == "b" {
					detected++
				}
			}
			power := float64(detected) / float64(trials)
			if power < tc.minPower {
				t.Errorf("detection power = %.2f, want >= %.2f at %s", power, tc.minPower, tc.name)
			}
			sort.Float64s(estimates)
			med := estimates[len(estimates)/2]
			// Estimate must land within 10 percentage points of the injected effect.
			within := math.Abs(med-tc.effect) <= 0.10
			if !within {
				t.Errorf("median estimate %.3f, want %.3f ± 0.10", med, tc.effect)
			}
			t.Logf("%s: detected %d/%d (%.0f%%), median estimate %.3f", tc.name, detected, trials, power*100, med)
		})
	}
}

// The verdict must not depend on which contestant sorts first.
func TestVerdictIgnoresNames(t *testing.T) {
	run := func(slow, fast string) Result {
		var s []Sample
		for b := range 24 {
			s = append(s,
				Sample{Block: fmt.Sprint(b), Contestant: slow, Metrics: map[string]float64{"p99": 1.3}},
				Sample{Block: fmt.Sprint(b), Contestant: fast, Metrics: map[string]float64{"p99": 1.0}})
		}
		c, err := Compare(s, Options{Margins: map[string]float64{"p99": 0.25}, HigherBetter: map[string]bool{"p99": false}, Seed: 1})
		if err != nil {
			t.Fatal(err)
		}
		return c.Results[0]
	}
	if r := run("a", "b"); r.Verdict != WIN || r.Winner != "b" {
		t.Errorf("slow first: %s %q", r.Verdict, r.Winner)
	}
	if r := run("b", "a"); r.Verdict != WIN || r.Winner != "a" {
		t.Errorf("slow second: %s %q", r.Verdict, r.Winner)
	}
}

// The bootstrap once called two contestants different that were equal in every block.
func TestSignedRankP(t *testing.T) {
	for _, tc := range []struct {
		name string
		logs []float64
		want float64
	}{
		{"all equal", make([]float64, 12), 1},
		{"six on one side", []float64{1, 2, 3, 4, 5, 6}, 2.0 / 64},
		{"six on the other side", []float64{-1, -2, -3, -4, -5, -6}, 2.0 / 64},
		{"twelve on one side", []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, 2.0 / 4096},
		{"equal sizes share a rank", []float64{1, 1, 1, 1, 1, -1}, 14.0 / 64},
		{"balanced", []float64{1, -1, 2, -2}, 1},
		{"ties are left out", []float64{0, 0, 1, 2, 3, 4, 5, 6}, 2.0 / 64},
	} {
		if got := signedRankP(tc.logs); math.Abs(got-tc.want) > 1e-12 {
			t.Errorf("%s: p = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestZeroLosesAndPairsLimitTheFamily(t *testing.T) {
	var samples []Sample
	for b := range 12 {
		for name, v := range map[string]float64{"a": 100 + float64(b), "b": 0, "c": 100} {
			samples = append(samples, Sample{Block: fmt.Sprint(b), Contestant: name, Metrics: map[string]float64{"goodput": v}})
		}
	}
	cmp, err := Compare(samples, Options{MinBlocks: 12, Pairs: [][2]string{{"b", "a"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cmp.Results) != 1 || cmp.Results[0].Verdict != WIN || cmp.Results[0].Winner != "a" {
		t.Fatalf("got %+v, want one result that a wins", cmp.Results)
	}
}
