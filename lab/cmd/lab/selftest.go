package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bench"
	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
	"github.com/andrewesweet/spnego-proxy/lab/internal/stats"
)

func init() {
	register("selftest", runSelftest)
}

// handicapRate leaves room for the +60 % build on one vCPU.
const handicapRate = 3000.0

func runSelftest(args []string) int {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	quick := fs.Bool("quick", false, "short rehearsal-sized selftest (under six minutes)")
	only := fs.String("only", "", "run one part: compare, headroom or oha")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "selftest: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	unlock, err := env.Lock()
	if err != nil {
		fmt.Fprintln(os.Stderr, "selftest:", err)
		return 1
	}
	defer unlock()
	if err := limitSocketBuffers(); err != nil {
		fmt.Fprintln(os.Stderr, "selftest:", err)
		return 1
	}

	ctx := context.Background()
	root := findLabRoot(mustGetwd())
	if root == "" {
		fmt.Fprintln(os.Stderr, "selftest: cannot locate repository root")
		return 1
	}
	baseDir, err := os.MkdirTemp("", "opencode-lab-selftest-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "selftest:", err)
		return 1
	}
	allPass := false
	defer func() {
		if allPass {
			os.RemoveAll(baseDir)
			return
		}
		fmt.Println("selftest: evidence kept in", baseDir)
	}()
	binDir := filepath.Join(baseDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "selftest:", err)
		return 1
	}

	// Build the contestant once and the helpers once.
	goContestant, err := env.LoadContestant("go")
	if err != nil {
		fmt.Fprintln(os.Stderr, "selftest:", err)
		return 1
	}
	goBin := filepath.Join(binDir, "go-proxy")
	if err := goContestant.BuildTo(ctx, "release", goBin); err != nil {
		fmt.Fprintln(os.Stderr, "selftest: build go:", err)
		return 1
	}
	loadgenBin, upstreamdBin, err := bench.BuildHelpers(ctx, root, binDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "selftest:", err)
		return 1
	}
	// The timed runs must never print the evidence from the preflight.
	if goContestant.Env == nil {
		goContestant.Env = make(map[string]string)
	}
	goContestant.Env["LAB_CHECK_HANDICAP"] = "0"
	goEntry := bench.Contestant{Name: "go", Bin: goBin, Env: goContestant.Env}

	allPass = true
	emit := func(name string, pass bool, format string, a ...any) {
		status := "PASS"
		if !pass {
			status = "FAIL"
			allPass = false
		}
		fmt.Printf("%s: %s %s\n", name, status, fmt.Sprintf(format, a...))
	}
	verbose := os.Getenv("LAB_SELFTEST_VERBOSE") != ""
	progress := func(msg string) {
		if verbose {
			fmt.Fprintf(os.Stderr, "[selftest] %s\n", msg)
		}
	}

	want := func(part string) bool { return *only == "" || *only == part }

	if want("compare") {
		// (a) A/A/A: the same Go binary under three names.
		blocks := 10
		fixedDur := 1500 * time.Millisecond
		s4Bytes := int64(1 << 30)
		s5Stages := []int{50, 100}
		s5Hold := 150 * time.Millisecond
		if !*quick {
			blocks = 24
			fixedDur = 2 * time.Second
			s4Bytes = 4 << 30
			s5Stages = []int{100, 500}
			s5Hold = 500 * time.Millisecond
		}
		aaaDir := filepath.Join(baseDir, "aaa")
		sumAAA, err := bench.Run(ctx, bench.Options{
			Contestants: []bench.Contestant{
				{Name: "a", Bin: goBin, Env: goContestant.Env},
				{Name: "b", Bin: goBin, Env: goContestant.Env},
				{Name: "c", Bin: goBin, Env: goContestant.Env},
			},
			Scenarios:        []string{"S1", "S1max", "S1wrk", "S2", "S4", "S5", "S8"},
			Budget:           1,
			Blocks:           blocks,
			WorkDir:          aaaDir,
			LoadgenBin:       loadgenBin,
			UpstreamdBin:     upstreamdBin,
			Quick:            *quick,
			FixedRates:       map[string]float64{"S1": handicapRate, "S2": 300},
			FixedRunDuration: fixedDur,
			S4Bytes:          s4Bytes,
			S5Stages:         s5Stages,
			S5Hold:           s5Hold,
			Progress:         progress,
		})
		if err != nil {
			emit("A/A/A", false, "run error: %v", err)
		} else {
			wins := 0
			maxDev := 0.0
			maxWin := ""
			minHolm := 1.0
			nResults := 0
			var winDetails []string
			if sumAAA.Comparison != nil {
				for _, r := range sumAAA.Comparison.Results {
					nResults++
					dev := math.Abs(r.MedianRatio - 1)
					if r.Blocks == blocks && dev > maxDev {
						maxDev = dev
					}
					if r.HolmP < minHolm {
						minHolm = r.HolmP
					}
					if r.Verdict == stats.WIN {
						wins++
						maxWin = fmt.Sprintf("%s %s/%s ratio=%.3f CI=[%.3f,%.3f] HolmP=%.4f",
							r.Metric, r.Pair[0], r.Pair[1], r.MedianRatio, r.CILow, r.CIHigh, r.HolmP)
						winDetails = append(winDetails, maxWin)
					}
				}
			}
			complete, limits := measuredMetrics(sumAAA, blocks)
			limited := 0
			for _, l := range limits {
				limited += l.comparisons
			}
			wantResults := 3 * bench.ClaimCount("S1", "S1max", "S1wrk", "S2", "S4", "S5", "S8") // three pairs
			pass := sumAAA.Invalid == 0 && wins == 0 && nResults == wantResults && complete+limited == wantResults
			discardN := 0
			for _, row := range sumAAA.Rows {
				if row.Discarded {
					discardN++
				}
			}
			detail := fmt.Sprintf("blocks=%d rows=%d discarded=%d invalid=%d complete comparisons=%d/%d wins=%d max|ratio-1|=%.1f%% minHolmP=%.4f",
				blocks, len(sumAAA.Rows), discardN, sumAAA.Invalid, complete, wantResults, wins, maxDev*100, minHolm)
			if wins > 0 {
				detail += " wins=[" + strings.Join(winDetails, "; ") + "]"
			}
			if sumAAA.Invalid > 0 {
				detail += " invalid=[" + invalidSummary(sumAAA.Rows) + "]"
			}
			for _, l := range limits {
				detail += fmt.Sprintf(" NOT MEASURED %s: a helper was the limit in %d rows, so %d comparisons are missing.", l.metric, l.rows, l.comparisons)
			}
			emit("A/A/A", pass, "%s report=%s", detail, sumAAA.Report)
		}

		// (b) Known handicaps built from patches in lab/handicaps.
		h25Bin := filepath.Join(binDir, "go-h25")
		h60Bin := filepath.Join(binDir, "go-h60")
		patch := filepath.Join(root, "lab", "handicaps", "cpu-burn.patch")
		perRound, perr := burnSecondsPerRound()
		var base float64
		if perr == nil && sumAAA == nil {
			perr = errors.New("the A/A/A run gave no baseline")
		}
		if perr == nil {
			base, perr = medianMetric(sumAAA.Rows, "S1", "cpu_per_1k")
		}
		if perr != nil {
			emit("handicap +60%", false, "calibration: %v", perr)
			emit("handicap +25%", false, "calibration: %v", perr)
		} else {
			prepare := func(pct int, bin string) error {
				path, rounds, err := sizedHandicap(patch, baseDir, pct, base, perRound)
				if err != nil {
					return err
				}
				if err := buildHandicap(ctx, root, goContestant, path, bin); err != nil {
					return err
				}
				return checkHandicap(ctx, bin, goContestant.Env, rounds)
			}
			if err := prepare(25, h25Bin); err != nil {
				emit("handicap +25%", false, "before comparison: %v", err)
			} else if err := prepare(60, h60Bin); err != nil {
				emit("handicap +60%", false, "before comparison: %v", err)
			} else {
				hBlocks := 12
				hDur := 1500 * time.Millisecond
				if !*quick {
					hBlocks = 24
					hDur = 2 * time.Second
				}
				sumH, err := bench.Run(ctx, bench.Options{
					Contestants: []bench.Contestant{
						{Name: "orig", Bin: goBin, Env: goContestant.Env},
						{Name: "h25", Bin: h25Bin, Env: goContestant.Env},
						{Name: "h60", Bin: h60Bin, Env: goContestant.Env},
					},
					Scenarios:        []string{"S1"},
					Budget:           1,
					Blocks:           hBlocks,
					WorkDir:          filepath.Join(baseDir, "handicap"),
					LoadgenBin:       loadgenBin,
					UpstreamdBin:     upstreamdBin,
					Quick:            *quick,
					FixedRates:       map[string]float64{"S1": handicapRate},
					FixedRunDuration: hDur,
					Progress:         progress,
				})
				if err != nil {
					emit("handicap +60%", false, "run error: %v", err)
					emit("handicap +25%", false, "run error: %v", err)
				} else {
					r60 := findPairResult(sumH, "S1/cpu_per_1k", "h60", "orig")
					r25 := findPairResult(sumH, "S1/cpu_per_1k", "h25", "orig")
					if r60 == nil {
						emit("handicap +60%", false, "rows=%d invalid=%d missing comparison [%s]", len(sumH.Rows), sumH.Invalid, invalidSummary(sumH.Rows))
						emit("handicap +25%", false, "missing comparison [%s]", invalidSummary(sumH.Rows))
					} else {
						est60 := (r60.MedianRatio - 1) * 100
						pass60 := sumH.Invalid == 0 && r60.Verdict == stats.WIN && r60.Winner == "orig" && math.Abs(est60-60) <= 10
						emit("handicap +60%", pass60, "h60/orig ratio=%.3f estimate=%+.1f%% (target +60%%, ±10; base %.3f s/1k, burn %.2f ns/round) CI=[%.3f,%.3f] n=%d verdict=%s winner=%s HolmP=%.4f rows=%d invalid=%d",
							r60.MedianRatio, est60, base, perRound*1e9, r60.CILow, r60.CIHigh, r60.Blocks, r60.Verdict, winnerOrDash(r60.Winner), r60.HolmP, len(sumH.Rows), sumH.Invalid)
						if r25 != nil {
							est25 := (r25.MedianRatio - 1) * 100
							pass25 := sumH.Invalid == 0 && r25.Verdict == stats.WIN && r25.Winner == "orig" && math.Abs(est25-25) <= 10
							emit("handicap +25%", pass25, "h25/orig ratio=%.3f estimate=%+.1f%% (target +25%%, ±10) CI=[%.3f,%.3f] n=%d verdict=%s winner=%s HolmP=%.4f",
								r25.MedianRatio, est25, r25.CILow, r25.CIHigh, r25.Blocks, r25.Verdict, winnerOrDash(r25.Winner), r25.HolmP)
						} else {
							emit("handicap +25%", false, "missing h25/orig comparison [%s]", invalidSummary(sumH.Rows))
						}
					}
				}
			}
		}

	}

	if want("headroom") {
		// (c) Generator/upstream headroom at the highest capacity seen.
		headDir := filepath.Join(baseDir, "headroom")
		sumHead, err := bench.Run(ctx, bench.Options{
			Contestants:      []bench.Contestant{goEntry},
			Scenarios:        []string{"S1"},
			Budget:           1,
			Blocks:           1,
			WorkDir:          headDir,
			LoadgenBin:       loadgenBin,
			UpstreamdBin:     upstreamdBin,
			Quick:            true,
			CapacityDuration: 400 * time.Millisecond,
			ConfirmDuration:  1200 * time.Millisecond,
			FixedRunDuration: 300 * time.Millisecond,
			Progress:         progress,
		})
		if err != nil {
			emit("headroom", false, "run error: %v", err)
		} else {
			var best *bench.CapacityTrial
			for i := range sumHead.Trials {
				t := &sumHead.Trials[i]
				if t.Pass && (best == nil || t.Rate > best.Rate) {
					best = t
				}
			}
			if best == nil {
				emit("headroom", false, "no passing capacity trial (invalid=%d)", sumHead.Invalid)
			} else {
				pass := best.GenCPUShare < 0.70 && best.UpstreamShare < 0.70
				emit("headroom", pass, "highest passing capacity=%.0f req/s generator=%.1f%% upstream=%.1f%% (limit 70%%; p99=%.2fms)",
					best.Rate, best.GenCPUShare*100, best.UpstreamShare*100, best.P99Ms)
			}
		}

	}

	// (d) Closed-loop S1 rate and p50 within 10 % of oha.
	if want("oha") {
		o, err := bench.CheckS1Oha(ctx, root, goEntry, loadgenBin, upstreamdBin, 1, 64, 2*time.Second)
		if err != nil {
			emit("oha", false, "error: %v", err)
		} else {
			pass := math.Abs(o.RateDiffPct) <= 10 && math.Abs(o.P50DiffPct) <= 10 &&
				o.OhaErrors <= int64(64*o.Pairs) && // one request per connection is cut off at the end
				math.Abs(float64(o.OhaStatus200)/(o.OhaRPS*o.Duration*float64(o.Pairs))-1) < 0.10
			emit("oha", pass, "req/s: gen=%.0f oha=%.0f (%+.1f%%); p50: gen=%.3fms oha=%.3fms (%+.1f%%); oha200=%d ohaErrors=%d",
				o.GenRPS, o.OhaRPS, o.RateDiffPct, o.GenP50Ms, o.OhaP50Ms, o.P50DiffPct, o.OhaStatus200, o.OhaErrors)
		}
	}

	if allPass {
		fmt.Println("selftest: PASS")
		return 0
	}
	fmt.Println("selftest: FAIL")
	return 1
}

// helperLimit is a metric that the lab left out because the generator or the
// upstream was too busy. That is a limit of this machine and no fault of the
// lab, but the metric is not measured either.
type helperLimit struct {
	metric      string
	rows        int // that lack it
	comparisons int
}

// measuredMetrics counts the comparisons that have every block, and names the
// incomplete ones where a busy helper explains each value that is missing. Both
// contestants need a valid row in every block for that.
func measuredMetrics(sum *bench.Summary, blocks int) (complete int, limits []helperLimit) {
	if sum.Comparison == nil {
		return 0, nil
	}
	type place struct {
		scenario, contestant string
		block                int
	}
	rows := map[place]bench.Row{}
	for _, row := range sum.Rows {
		if row.Valid && !row.Discarded {
			rows[place{row.Scenario, row.Contestant, row.Block}] = row
		}
	}
	limited := map[string]map[place]bool{}
	for _, r := range sum.Comparison.Results {
		if r.Blocks == blocks {
			complete++
			continue
		}
		scenario, metric, _ := strings.Cut(r.Metric, "/")
		gone, explained := map[place]bool{}, true
		for block := range blocks {
			for _, name := range r.Pair {
				at := place{scenario, name, block}
				row, ran := rows[at]
				if _, measured := row.Metrics[metric]; !measured {
					gone[at] = true
					explained = explained && ran && row.Metrics["helper_limited"] == 1
				}
			}
		}
		if !explained || len(gone) == 0 || !slices.Contains([]string{"S1max/throughput_rps", "S4/gib_per_s"}, r.Metric) {
			continue
		}
		if limited[r.Metric] == nil {
			limited[r.Metric] = map[place]bool{}
			limits = append(limits, helperLimit{metric: r.Metric})
		}
		maps.Copy(limited[r.Metric], gone)
		i := slices.IndexFunc(limits, func(l helperLimit) bool { return l.metric == r.Metric })
		limits[i].comparisons++
		limits[i].rows = len(limited[r.Metric])
	}
	return complete, limits
}

func winnerOrDash(w string) string {
	if w == "" {
		return "-"
	}
	return w
}

func invalidSummary(rows []bench.Row) string {
	var parts []string
	n := 0
	for _, r := range rows {
		if r.Valid {
			continue
		}
		n++
		if len(parts) < 4 {
			parts = append(parts, fmt.Sprintf("%s b%d %s: %s", r.Scenario, r.Block, r.Contestant, r.InvalidReason))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	s := strings.Join(parts, " | ")
	if n > len(parts) {
		s += fmt.Sprintf(" (+%d more)", n-len(parts))
	}
	return s
}

func findPairResult(sum *bench.Summary, metric, a, b string) *stats.Result {
	if sum == nil || sum.Comparison == nil {
		return nil
	}
	for i := range sum.Comparison.Results {
		r := &sum.Comparison.Results[i]
		if r.Metric != metric {
			continue
		}
		if (r.Pair[0] == a && r.Pair[1] == b) || (r.Pair[0] == b && r.Pair[1] == a) {
			return r
		}
	}
	return nil
}

func buildHandicap(ctx context.Context, root string, c env.Contestant, patchPath, outBin string) error {
	scratch, err := os.MkdirTemp("", "opencode-lab-handicap-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)
	// Copy the tracked Go proxy tree from HEAD; never modify the checkout.
	git := exec.CommandContext(ctx, "git", "-C", root, "archive", "HEAD")
	tar := exec.CommandContext(ctx, "tar", "-x", "-C", scratch)
	pipe, err := git.StdoutPipe()
	if err != nil {
		return err
	}
	tar.Stdin = pipe
	var tarErr, gitErr strings.Builder
	tar.Stderr = &tarErr
	git.Stderr = &gitErr
	if err := tar.Start(); err != nil {
		return err
	}
	if err := git.Start(); err != nil {
		_ = tar.Wait()
		return err
	}
	gitWErr := git.Wait()
	tarWErr := tar.Wait()
	if gitWErr != nil || tarWErr != nil {
		return fmt.Errorf("scratch copy: git=%v (%s) tar=%v (%s)", gitWErr, gitErr.String(), tarWErr, tarErr.String())
	}
	patchCmd := exec.CommandContext(ctx, "patch", "-p1", "--batch", "--forward", "-i", patchPath)
	patchCmd.Dir = scratch
	if out, err := patchCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("apply %s: %w: %s", filepath.Base(patchPath), err, strings.TrimSpace(string(out)))
	}
	buildCmd := c.Build["release"]
	if buildCmd == "" {
		return fmt.Errorf("contestant %s has no release build", c.Name)
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", buildCmd)
	cmd.Dir = scratch
	envList := []string{"OUT=" + outBin, "GOPROXY=off"}
	for k, v := range c.EnvFor(env.Limits{Workers: 1}) {
		envList = append(envList, k+"="+v)
	}
	cmd.Env = append(os.Environ(), envList...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("build handicap %s: %w: %s", filepath.Base(patchPath), err, strings.TrimSpace(string(out)))
	}
	if st, err := os.Stat(outBin); err != nil || st.Size() == 0 {
		return fmt.Errorf("handicap binary missing after build: %v", err)
	}
	return nil
}
