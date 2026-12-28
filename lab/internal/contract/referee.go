package contract

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// RefereeTable is lab/contract/referee.json: what the cases must say about the
// reference proxy, lab/cmd/traceref.
type RefereeTable struct {
	available map[string]wireCase

	// Cases are the wire cases that can judge the reference proxy. A star at
	// the end stands for the rest of the name.
	Cases []string `json:"cases"`
	// NotApplicable names cases about the same rules that cannot, and why.
	NotApplicable map[string]string `json:"not_applicable"`
	// Variants keep the rules, so every case must pass. The value names the
	// cases that do not apply to a variant, and why. "" is the plain proxy. A case
	// that needs the machine for itself judges only that one and the faults.
	Variants map[string]map[string]string `json:"variants"`
	// Faults lists the cases that must fail. The others need not judge.
	Faults map[string][]string `json:"faults"`
	// NotJudged are the faults that no case shows, and why.
	NotJudged map[string]string `json:"not_judged"`
}

// LoadRefereeTable reads the table and expands the names of its cases.
func LoadRefereeTable() (*RefereeTable, error) {
	dir, err := ContractDir()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "referee.json"))
	if err != nil {
		return nil, err
	}
	var t RefereeTable
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, fmt.Errorf("referee.json: %w", err)
	}
	all, err := wireCases(dir)
	if err != nil {
		return nil, err
	}
	t.available = make(map[string]wireCase, len(all))
	for _, c := range all {
		if _, exists := t.available[c.ID]; exists {
			return nil, fmt.Errorf("duplicate wire case %q", c.ID)
		}
		t.available[c.ID] = c
	}
	var ids []string
	for _, pattern := range t.Cases {
		found := false
		for _, c := range all {
			if ok, _ := path.Match(pattern, c.ID); ok && t.NotApplicable[c.ID] == "" {
				found = true
				ids = append(ids, c.ID)
			}
		}
		if !found {
			return nil, fmt.Errorf("referee.json: no case is called %q", pattern)
		}
	}
	slices.Sort(ids)
	t.Cases = slices.Compact(ids)
	return &t, nil
}

// Check compares the table with the names that the reference proxy knows.
func (t *RefereeTable) Check(faults, variants []string) error {
	var wrong []string
	add := func(format string, args ...any) { wrong = append(wrong, fmt.Sprintf(format, args...)) }
	known := func(where, id string) {
		if !slices.Contains(t.Cases, id) {
			add("%s names %q, which is none of the cases", where, id)
		}
	}
	for _, name := range faults {
		if len(t.Faults[name]) > 0 == (t.NotJudged[name] != "") {
			add("the fault %q must have either cases or a reason why it is not judged", name)
		}
	}
	for _, name := range slices.Concat(slices.Collect(maps.Keys(t.Faults)), slices.Collect(maps.Keys(t.NotJudged))) {
		if !slices.Contains(faults, name) {
			add("the proxy has no fault %q", name)
		}
	}
	for name, ids := range t.Faults {
		for _, id := range ids {
			known("the fault "+name, id)
		}
	}
	for _, name := range append([]string{""}, variants...) {
		if _, ok := t.Variants[name]; !ok {
			add("the variant %q is missing", name)
		}
	}
	for name, except := range t.Variants {
		if name != "" && !slices.Contains(variants, name) {
			add("the proxy has no variant %q", name)
		}
		for id, why := range except {
			known("the variant "+name, id)
			if why == "" {
				add("the variant %s leaves %s out without a reason", name, id)
			}
		}
	}
	if len(wrong) == 0 {
		return nil
	}
	slices.Sort(wrong)
	return fmt.Errorf("referee.json: %s", strings.Join(wrong, "; "))
}

// Unshown returns the cases that no fault of the table has to fail.
func (t *RefereeTable) Unshown() []string {
	var ids []string
	for _, id := range t.Cases {
		if !slices.ContainsFunc(slices.Collect(maps.Values(t.Faults)), func(v []string) bool { return slices.Contains(v, id) }) {
			ids = append(ids, id)
		}
	}
	return ids
}

// Ruling is one line of the referee: a case, the proxy that it judged, and
// whether the verdict is the right one.
type Ruling struct {
	Proxy  string // "variant NAME", "fault NAME" or "plain"
	Want   string // VerdictPass or VerdictFail
	Result CaseResult
}

// Right reports whether the case said what it had to.
func (r Ruling) Right() bool { return r.Result.Verdict == r.Want }

// RefereeOptions configures Referee.
type RefereeOptions struct {
	Binary string // of the reference proxy
	Jobs   int    // cases at the same time
	Only   []string
	Cases  []string // only these cases, and with a fault also those that need not judge
	Report func(Ruling)
}

func matchesOne(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		ok, _ := path.Match(p, name)
		return ok
	})
}

// Referee judges the cases by the reference proxy. Cases in the table may
// share a KDC. A case that counts KDC traffic starts its own.
func Referee(ctx context.Context, t *RefereeTable, opts RefereeOptions) ([]Ruling, error) {
	defer cleanupTLSFallbackDirs()
	dir, err := os.MkdirTemp("", "lab-referee-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	shared, err := env.StartKDC(ctx)
	if err != nil {
		return nil, fmt.Errorf("start KDC: %w", err)
	}
	defer func() { _ = shared.Stop() }()

	type job struct {
		ruling Ruling
		bin    string
		run    wireCase
	}
	var jobs []job
	add := func(kind, name, want string, ids []string) error {
		label := strings.TrimSpace(kind + " " + name)
		if len(opts.Only) > 0 && !matchesOne(opts.Only, name) || len(ids) == 0 {
			return nil
		}
		// The cases start a binary without knowing about faults, so each proxy is a
		// script. All of them are written before the first process starts: a script
		// that another process holds open for writing cannot be run.
		bin := filepath.Join(dir, strings.ReplaceAll(label, " ", "-"))
		script := fmt.Sprintf("#!/bin/sh\nexec '%s' -%s='%s' \"$@\"\n", opts.Binary, kind, name)
		if name == "" {
			script = fmt.Sprintf("#!/bin/sh\nexec '%s' \"$@\"\n", opts.Binary)
		}
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
			return err
		}
		for _, id := range ids {
			c, ok := t.available[id]
			if !ok {
				return fmt.Errorf("no case %q", id)
			}
			jobs = append(jobs, job{Ruling{Proxy: label, Want: want, Result: CaseResult{ID: id}}, bin, c})
		}
		return nil
	}
	chosen := func(ids []string) []string {
		if len(opts.Cases) == 0 {
			return ids
		}
		return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return !matchesOne(opts.Cases, id) })
	}
	for _, name := range slices.Sorted(maps.Keys(t.Variants)) {
		ids := slices.DeleteFunc(slices.Clone(t.Cases), func(id string) bool {
			return t.Variants[name][id] != "" || name != "" && !t.available[id].Parallel
		})
		kind := "variant"
		if name == "" {
			kind = "plain"
		}
		if err := add(kind, name, VerdictPass, chosen(ids)); err != nil {
			return nil, err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(t.Faults)) {
		if err := add("fault", name, VerdictFail, chosen(t.Faults[name])); err != nil {
			return nil, err
		}
	}
	if len(jobs) == 0 {
		return nil, fmt.Errorf("nothing to run")
	}

	// The long ones first, so that none of them is left alone at the end.
	slices.SortStableFunc(jobs, func(a, b job) int { return caseWeight(b.run.ID) - caseWeight(a.run.ID) })
	rulings := make([]Ruling, len(jobs))
	slots := make(chan struct{}, max(opts.Jobs, 1))
	var wg sync.WaitGroup
	var mu sync.Mutex
	judge := func(i int) {
		j := jobs[i]
		j.ruling.Result = j.run.Judge(ctx, &CaseContext{Bin: j.bin, executable: opts.Binary, KDC: shared})
		rulings[i] = j.ruling
		if opts.Report != nil {
			mu.Lock()
			defer mu.Unlock()
			opts.Report(j.ruling)
		}
	}
	var alone []int
	for i, j := range jobs {
		if !j.run.Parallel {
			alone = append(alone, i)
			continue
		}
		slots <- struct{}{}
		// Starting everything at once would only measure the start of 40 KDCs.
		time.Sleep(20 * time.Millisecond)
		wg.Go(func() {
			defer func() { <-slots }()
			judge(i)
		})
	}
	wg.Wait()
	for _, i := range alone {
		judge(i)
	}
	return rulings, ctx.Err()
}

// caseWeight is how long a case takes on an idle machine, in seconds. Only the
// order of the referee depends on it.
func caseWeight(id string) int {
	return map[string]int{
		"auth-cached-ticket-refresh":            33,
		"rule-breaker-6-refresh-early":          32,
		"rule-breaker-6-declined-renewal":       31,
		"rule-breaker-6-expired-service-ticket": 31,
		"rule-breaker-15-lost-answers":          14,
		"rule-promise-tunnel-20-log-line":       13,
		"rule-promise-tunnel-16-progress":       12,
		"rule-promise-tunnel-16-blocked":        10,
		"rule-promise-tunnel-15-reset":          9,
		"rule-promise-tunnel-6-setup-timeout":   6,
	}[id]
}
