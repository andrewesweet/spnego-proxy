package contract

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// CaseResult is the verdict of one case (declarative or coded). Error says why
// it is not PASS. Tries is the number of runs that it took, if more than one.
type CaseResult struct {
	ID        string `json:"id"`
	Catalogue string `json:"catalogue"`
	Kind      string `json:"kind"`
	Parallel  bool   `json:"parallel"`
	Verdict   string `json:"verdict"`
	Error     string `json:"error,omitempty"`
	Duration  string `json:"duration,omitempty"`
	Tries     int    `json:"tries,omitempty"`
}

// CatalogueResult is one line of the contract report.
type CatalogueResult struct {
	ID       string       `json:"id"`
	Gate     string       `json:"gate"`
	Priority string       `json:"priority"`
	Verdict  string       `json:"verdict"`
	CaseIDs  []string     `json:"case_ids,omitempty"`
	Failure  string       `json:"failure,omitempty"`
	Cases    []CaseResult `json:"cases,omitempty"`
}

// RunReport is the full result of one conform invocation.
type RunReport struct {
	Contestant string            `json:"contestant,omitempty"`
	Binary     string            `json:"binary,omitempty"`
	Results    []CatalogueResult `json:"results"`
	Cases      []CaseResult      `json:"cases"`
	Totals     Totals            `json:"totals"`
}

// RunOptions configures RunConform.
type RunOptions struct {
	Contestant string
	Binary     string
	IDs        []string
	Jobs       int
	BaseEnv    map[string]string
	Profile    string
}

// CaseContext is handed to coded cases.
type CaseContext struct {
	answers    *answers
	executable string // The binary behind a referee wrapper, for process checks.
	Bin        string
	KDC        *env.KDC
	BaseEnv    map[string]string
	cpuQuota   int // in percent of one CPU, for the proxies that startProxy starts; 0 for no limit
}

// CodedCase describes one coded black-box case.
type CodedCase struct {
	ID        string
	Catalogue string
	Catches   string
	Parallel  bool
	Run       func(ctx context.Context, cc *CaseContext) error
}

// CodedCases is populated by coded_*.go init() functions.
var CodedCases []CodedCase

func registerCoded(c CodedCase) {
	CodedCases = append(CodedCases, c)
}

type wireCase struct {
	ID, Catalogue, Kind string
	Parallel            bool
	run                 func(context.Context, *CaseContext) error
}

func (c CodedCase) wire() wireCase {
	return wireCase{c.ID, c.Catalogue, "coded", c.Parallel, c.run}
}

// wireCases gives conform and the referee the same cases and the same way
// to run them. Keep their order for the conform report.
func wireCases(dir string) ([]wireCase, error) {
	files, err := LoadCaseFiles(filepath.Join(dir, "cases"))
	if err != nil {
		return nil, err
	}
	all := make([]wireCase, 0, len(files)+len(CodedCases))
	for _, c := range files {
		all = append(all, wireCase{c.ID, c.Catalogue, "declarative", c.IsParallel(),
			func(ctx context.Context, cc *CaseContext) error {
				return ExecuteDeclarative(ctx, c, cc.KDC, cc.Bin, cc.BaseEnv)
			}})
	}
	for _, c := range CodedCases {
		all = append(all, c.wire())
	}
	return all, nil
}

// RunConform loads the catalogue and cases, runs everything selected, and
// returns the per-catalogue verdicts and totals.
func RunConform(ctx context.Context, opts RunOptions) (*RunReport, error) {
	defer cleanupTLSFallbackDirs()
	cat, err := LoadCatalogue()
	if err != nil {
		return nil, err
	}
	contractDir, err := ContractDir()
	if err != nil {
		return nil, err
	}
	specs, err := wireCases(contractDir)
	if err != nil {
		return nil, err
	}
	selectedCatalogue := map[string]bool{}
	selectedCase := map[string]bool{}
	for _, e := range cat.Entries {
		if len(opts.IDs) == 0 {
			selectedCatalogue[e.ID] = true
			continue
		}
		for _, want := range opts.IDs {
			if e.ID == want {
				selectedCatalogue[e.ID] = true
			}
		}
	}
	for _, id := range opts.IDs {
		selectedCase[id] = true
	}

	specs = slices.DeleteFunc(specs, func(c wireCase) bool {
		return !selectedCatalogue[c.Catalogue] && !selectedCase[c.ID]
	})
	if len(opts.IDs) > 0 {
		// Allow filtering by case id as well: if an id names a case but not
		// a catalogue entry, include its catalogue entry in the report.
		for _, sp := range specs {
			selectedCatalogue[sp.Catalogue] = true
		}
	}

	// Shared KDC for declarative cases and coded cases that use cc.KDC.
	sharedKDC, err := env.StartKDC(ctx)
	if err != nil {
		return nil, fmt.Errorf("start KDC: %w", err)
	}
	defer func() { _ = sharedKDC.Stop() }()

	results := make([]CaseResult, len(specs))
	jobs := opts.Jobs
	if jobs <= 0 {
		jobs = 8
	}
	sem := make(chan struct{}, jobs)
	var wg sync.WaitGroup
	runOne := func(i int, sp wireCase, parallel bool) {
		defer wg.Done()
		if parallel {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[i] = CaseResult{ID: sp.ID, Catalogue: sp.Catalogue, Kind: sp.Kind, Parallel: sp.Parallel, Verdict: VerdictNotMeasured, Error: "the run ended before the case started: " + ctx.Err().Error()}
				return
			}
		}
		results[i] = sp.Judge(ctx, &CaseContext{Bin: opts.Binary, KDC: sharedKDC, BaseEnv: opts.BaseEnv})
	}
	// Parallel-safe cases first.
	for i, sp := range specs {
		if !sp.Parallel {
			continue
		}
		wg.Add(1)
		go runOne(i, sp, true)
	}
	wg.Wait()
	// Serial cases run one at a time so KDC log counts are stable.
	for i, sp := range specs {
		if sp.Parallel {
			continue
		}
		wg.Add(1)
		go runOne(i, sp, false)
		wg.Wait()
	}
	// Group by catalogue entry.
	byCat := map[string][]CaseResult{}
	for _, r := range results {
		byCat[r.Catalogue] = append(byCat[r.Catalogue], r)
	}
	report := &RunReport{Contestant: opts.Contestant, Binary: opts.Binary}

	selectedEntries := cat.SelectIDs(opts.IDs)
	// Include catalogue entries reached through a case-id filter too.
	if len(opts.IDs) > 0 {
		seen := map[string]bool{}
		for _, e := range selectedEntries {
			seen[e.ID] = true
		}
		for _, e := range cat.Entries {
			if selectedCatalogue[e.ID] && !seen[e.ID] {
				selectedEntries = append(selectedEntries, e)
			}
		}
		sort.SliceStable(selectedEntries, func(i, j int) bool {
			return indexOfEntry(cat, selectedEntries[i].ID) < indexOfEntry(cat, selectedEntries[j].ID)
		})
	}
	for _, e := range selectedEntries {
		cr := CatalogueResult{ID: e.ID, Gate: e.Gate, Priority: e.Priority}
		cases := byCat[e.ID]
		sort.SliceStable(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
		cr.Cases = cases
		for _, c := range cases {
			cr.CaseIDs = append(cr.CaseIDs, c.ID)
		}
		if len(cases) == 0 {
			cr.Verdict = VerdictNotCovered
		} else {
			cr.Verdict = VerdictPass
			var words []string
			for _, c := range cases {
				if c.Verdict == VerdictPass {
					continue
				}
				if cr.Verdict != VerdictFail {
					cr.Verdict = c.Verdict
				}
				word := c.ID + ": "
				if c.Verdict == VerdictNotMeasured {
					word += "not measured: "
				}
				words = append(words, word+c.Error)
			}
			cr.Failure = strings.Join(words, " | ")
		}
		report.Results = append(report.Results, cr)
	}
	report.Cases = results
	report.Totals = computeTotals(report.Results)
	return report, nil
}

func indexOfEntry(cat *Catalogue, id string) int {
	for i, e := range cat.Entries {
		if e.ID == id {
			return i
		}
	}
	return 1 << 30
}

func computeTotals(results []CatalogueResult) Totals {
	t := Totals{
		ByVerdict:  map[string]int{},
		ByPriority: map[string]int{},
		ByGate:     map[string]int{},
		Matrix:     map[string]int{},
	}
	for _, r := range results {
		t.Total++
		t.ByVerdict[r.Verdict]++
		t.ByPriority[r.Priority]++
		t.ByGate[r.Gate]++
		t.Matrix[r.Priority+"/"+r.Gate+"/"+r.Verdict]++
	}
	return t
}

// ExitCode returns 3 when a P0 wire id has no case, 1 when a P0 wire id
// fails, 4 when an id of any priority was not measured, and 0 otherwise.
func (r *RunReport) ExitCode() int {
	missingP0Wire := false
	failedP0Wire := false
	notMeasured := false
	for _, res := range r.Results {
		notMeasured = notMeasured || res.Verdict == VerdictNotMeasured
		if res.Priority != "P0" || res.Gate != "wire" {
			continue
		}
		switch res.Verdict {
		case VerdictNotCovered:
			missingP0Wire = true
		case VerdictFail:
			failedP0Wire = true
		}
	}
	if missingP0Wire {
		return 3
	}
	if failedP0Wire {
		return 1
	}
	if notMeasured {
		return ExitNotMeasured
	}
	return 0
}

// FormatReport prints one line per catalogue id plus totals.
func FormatReport(r *RunReport) string {
	var b strings.Builder
	for _, res := range r.Results {
		line := fmt.Sprintf("%-22s %-4s %-6s %-12s", res.ID, res.Priority, res.Gate, res.Verdict)
		switch res.Verdict {
		case VerdictFail, VerdictNotMeasured:
			fail := strings.ReplaceAll(res.Failure, "\n", " | ")
			if len(fail) > 1600 {
				fail = fail[:1600] + "..."
			}
			line += " " + fail
		case VerdictNotCovered:
			line += " (no case)"
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\n")
	b.WriteString("totals by verdict: ")
	for _, k := range sortedKeys(r.Totals.ByVerdict) {
		b.WriteString(fmt.Sprintf("%s=%d ", k, r.Totals.ByVerdict[k]))
	}
	b.WriteString("\n")
	b.WriteString("totals by priority: ")
	for _, k := range sortedKeys(r.Totals.ByPriority) {
		b.WriteString(fmt.Sprintf("%s=%d ", k, r.Totals.ByPriority[k]))
	}
	b.WriteString("\n")
	b.WriteString("totals by gate: ")
	for _, k := range sortedKeys(r.Totals.ByGate) {
		b.WriteString(fmt.Sprintf("%s=%d ", k, r.Totals.ByGate[k]))
	}
	b.WriteString("\n")
	b.WriteString("totals by priority/gate/verdict:\n")
	for _, k := range sortedKeys(r.Totals.Matrix) {
		b.WriteString(fmt.Sprintf("  %s=%d\n", k, r.Totals.Matrix[k]))
	}
	return b.String()
}
