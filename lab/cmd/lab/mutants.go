package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/contract"
	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func init() {
	register("mutants", runMutants)
}

type mutantPatch struct {
	Name     string
	Path     string
	Expected []string
}

var expectedHeaderRE = regexp.MustCompile(`(?i)^#\s*expected\s*:\s*(.*)$`)

func parseMutantHeader(path string) ([]string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			break
		}
		m := expectedHeaderRE.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		var ids []string
		for _, f := range strings.FieldsFunc(m[1], func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		}) {
			if f != "" {
				ids = append(ids, f)
			}
		}
		return ids, true, nil
	}
	return nil, false, sc.Err()
}

func loadMutantPatches(dir string, only []string) ([]mutantPatch, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".patch") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []mutantPatch
	for _, name := range names {
		p := mutantPatch{Name: strings.TrimSuffix(name, ".patch"), Path: filepath.Join(dir, name)}
		if len(only) > 0 && !matchesMutantOnly(p.Name, only) {
			continue
		}
		expected, ok, err := parseMutantHeader(p.Path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if !ok {
			return nil, fmt.Errorf("%s: missing '# expected:' header", name)
		}
		p.Expected = expected
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no patches matched")
	}
	return out, nil
}

func matchesMutantOnly(name string, only []string) bool {
	for _, raw := range only {
		t := strings.TrimSpace(raw)
		t = strings.TrimSuffix(t, ".patch")
		if t == "" {
			continue
		}
		if name == t || strings.HasPrefix(name, t+"-") || strings.HasPrefix(name, t+".") {
			return true
		}
		allDigits := true
		for _, r := range t {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			// Accept "1" or "01" for "01-name".
			if len(t) == 1 {
				t = "0" + t
			}
			if strings.HasPrefix(name, t+"-") {
				return true
			}
		}
	}
	return false
}

type mutantOutcome struct {
	Patch       mutantPatch
	NewFailed   []string
	Verdict     string
	Err         error
	Unexpected  []string
	BuildFailed bool
}

func runMutants(args []string) int {
	fs := flag.NewFlagSet("mutants", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	only := fs.String("only", "", "comma-separated patch number/name filter (e.g. 03 or 03,07)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "mutants: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	root := findLabRoot(mustGetwd())
	if root == "" {
		fmt.Fprintln(os.Stderr, "mutants: cannot locate repository root")
		return 1
	}
	var onlyList []string
	if strings.TrimSpace(*only) != "" {
		onlyList = strings.Split(*only, ",")
	}
	patches, err := loadMutantPatches(filepath.Join(root, "lab", "mutants"), onlyList)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mutants:", err)
		return 2
	}
	goContestant, err := env.LoadContestant("go")
	if err != nil {
		fmt.Fprintln(os.Stderr, "mutants:", err)
		return 1
	}
	tmpDir, err := os.MkdirTemp("", "opencode-lab-mutants-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "mutants:", err)
		return 1
	}
	defer os.RemoveAll(tmpDir)
	binDir := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "mutants:", err)
		return 1
	}

	ctx := context.Background()
	baseBin := filepath.Join(binDir, "go-base")
	if err := goContestant.BuildTo(ctx, "release", baseBin); err != nil {
		fmt.Fprintln(os.Stderr, "mutants: build baseline:", err)
		return 1
	}
	baseEnv := goContestant.EnvFor(env.Limits{Workers: 2})
	baseReport, err := runMutantConform(ctx, baseBin, baseEnv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mutants: baseline conform:", err)
		return 1
	}
	baseFailed := map[string]bool{}
	for _, r := range baseReport.Results {
		if r.Verdict == contract.VerdictFail {
			baseFailed[r.ID] = true
		}
	}
	fmt.Fprintf(os.Stderr, "baseline: %d failing catalogue ids\n", len(baseFailed))

	// Build every selected mutant, sequential to keep host CPU low.
	bins := make(map[string]string, len(patches))
	for _, p := range patches {
		bin := filepath.Join(binDir, p.Name)
		if err := buildHandicap(ctx, root, goContestant, p.Path, bin); err != nil {
			fmt.Fprintf(os.Stderr, "mutants: build %s: %v\n", p.Name, err)
			bins[p.Name] = ""
			continue
		}
		bins[p.Name] = bin
	}

	outcomes := make([]mutantOutcome, len(patches))
	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	for i, p := range patches {
		i, p := i, p
		wg.Add(1)
		go func() {
			defer wg.Done()
			out := mutantOutcome{Patch: p}
			sem <- struct{}{}
			defer func() { <-sem }()
			defer func() {
				fmt.Fprintf(os.Stderr, "%s: %s %s\n", p.Name, outcomes[i].Verdict, strings.Join(outcomes[i].NewFailed, ","))
			}()
			bin := bins[p.Name]
			if bin == "" {
				out.Verdict = "BUILD-FAIL"
				out.Err = errors.New("patch did not build")
				outcomes[i] = out
				return
			}
			report, err := runMutantConform(ctx, bin, baseEnv)
			if err != nil {
				out.Verdict = "ERROR"
				out.Err = err
				outcomes[i] = out
				return
			}
			expected := map[string]bool{}
			for _, id := range p.Expected {
				expected[id] = true
			}
			var expectedHits, unexpected, unmeasured []string
			for _, r := range report.Results {
				if r.Verdict == contract.VerdictNotMeasured && expected[r.ID] {
					unmeasured = append(unmeasured, r.ID)
				}
				if r.Verdict != contract.VerdictFail || baseFailed[r.ID] {
					continue
				}
				if expected[r.ID] {
					expectedHits = append(expectedHits, r.ID)
				} else {
					unexpected = append(unexpected, r.ID)
				}
			}
			// Timing-sensitive cases can flake independently of the patch.
			// Confirm any unexpected failures by re-running only those ids on
			// the mutant and on the unmodified binary.
			var confirmedUnexpected []string
			if len(unexpected) > 0 {
				mutSet, err := runMutantConformIDs(ctx, bin, baseEnv, unexpected)
				if err != nil {
					out.Verdict = "ERROR"
					out.Err = fmt.Errorf("confirm %s on mutant: %w", strings.Join(unexpected, ","), err)
					outcomes[i] = out
					return
				}
				var survivors []string
				for _, id := range unexpected {
					if mutSet[id] {
						survivors = append(survivors, id)
					}
				}
				if len(survivors) > 0 {
					baseSet, err := runMutantConformIDs(ctx, baseBin, baseEnv, survivors)
					if err != nil {
						out.Verdict = "ERROR"
						out.Err = fmt.Errorf("confirm %s on baseline: %w", strings.Join(survivors, ","), err)
						outcomes[i] = out
						return
					}
					for _, id := range survivors {
						if !baseSet[id] {
							confirmedUnexpected = append(confirmedUnexpected, id)
						}
					}
				}
			}
			out.NewFailed = append(out.NewFailed, expectedHits...)
			out.NewFailed = append(out.NewFailed, confirmedUnexpected...)
			sort.Strings(out.NewFailed)
			out.Unexpected = append(out.Unexpected, confirmedUnexpected...)
			sort.Strings(out.Unexpected)
			switch {
			case len(expectedHits) == 0 && len(unmeasured) > 0:
				out.Verdict = contract.VerdictNotMeasured
				out.Err = fmt.Errorf("not measured: %s", strings.Join(unmeasured, ","))
			case len(out.NewFailed) == 0:
				out.Verdict = "MISSED"
			case len(expectedHits) > 0:
				out.Verdict = "CAUGHT"
			default:
				out.Verdict = "MISATTRIBUTED"
			}
			outcomes[i] = out
		}()
	}
	wg.Wait()

	missed := 0
	failedRun := false
	for _, out := range outcomes {
		line := fmt.Sprintf("%s expected=[%s] newly-failed=[%s] verdict=%s",
			out.Patch.Name,
			strings.Join(out.Patch.Expected, " "),
			strings.Join(out.NewFailed, " "),
			out.Verdict)
		if len(out.Unexpected) > 0 {
			line += fmt.Sprintf(" unexpected=[%s]", strings.Join(out.Unexpected, " "))
		}
		if out.Err != nil {
			line += fmt.Sprintf(" error=%q", out.Err.Error())
		}
		fmt.Println(line)
		switch out.Verdict {
		case "MISSED":
			missed++
		case "BUILD-FAIL", "ERROR", contract.VerdictNotMeasured:
			failedRun = true
		}
	}
	if failedRun {
		return 1
	}
	if missed > 0 {
		return 1
	}
	return 0
}

func runMutantConform(ctx context.Context, bin string, baseEnv map[string]string) (*contract.RunReport, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	return contract.RunConform(cctx, contract.RunOptions{
		Contestant: "go",
		Binary:     bin,
		Jobs:       2,
		BaseEnv:    baseEnv,
		Profile:    "release",
	})
}

func runMutantConformIDs(ctx context.Context, bin string, baseEnv map[string]string, ids []string) (map[string]bool, error) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	report, err := contract.RunConform(cctx, contract.RunOptions{
		Contestant: "go",
		Binary:     bin,
		IDs:        ids,
		Jobs:       2,
		BaseEnv:    baseEnv,
		Profile:    "release",
	})
	if err != nil {
		return nil, err
	}
	failed := map[string]bool{}
	for _, r := range report.Results {
		if r.Verdict == contract.VerdictFail {
			failed[r.ID] = true
		}
	}
	return failed, nil
}
