package bench

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/stats"
)

type sessionPlan struct {
	RTT         time.Duration     `json:"rtt_ns"`
	Quick       bool              `json:"quick"`
	Workload    string            `json:"workload_sha256"`
	Binaries    map[string]string `json:"binary_sha256"`
	Helpers     map[string]string `json:"helper_sha256"` // none in older sessions
	Seed        int64             `json:"order_seed"`
	Blocks      int               `json:"blocks"`
	Scenarios   []string          `json:"scenarios"`
	Contestants []string          `json:"contestants"`
}

func writePlan(opts Options) error {
	// Keep held-out workload details and binary paths out of the report.
	shape, err := json.Marshal(opts.Workload)
	if err != nil {
		return err
	}
	plan := sessionPlan{Blocks: opts.Blocks, Scenarios: opts.Scenarios, Contestants: contestantNames(opts.Contestants),
		RTT: opts.RTT, Quick: opts.Quick, Seed: opts.OrderSeed, Workload: fmt.Sprintf("%x", sha256.Sum256(shape)), Binaries: map[string]string{}, Helpers: map[string]string{}}
	for _, c := range opts.Contestants {
		hash := fileHash(c.Bin)
		if hash == "unreadable" {
			return fmt.Errorf("cannot fingerprint %s", c.Name)
		}
		plan.Binaries[c.Name] = hash
	}
	// They come from the checkout of the run, which need not be the one of this program.
	for name, path := range map[string]string{"loadgen": opts.LoadgenBin, "upstreamd": opts.UpstreamdBin} {
		if path == "" {
			continue
		}
		if plan.Helpers[name] = fileHash(path); plan.Helpers[name] == "unreadable" {
			return fmt.Errorf("cannot fingerprint %s", name)
		}
	}
	data, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(opts.WorkDir, "plan.json"), append(data, '\n'), 0644)
}

// sameHelpers compares the generator and the upstream of two sessions, as far as both name them.
func sameHelpers(a, b sessionPlan) bool {
	return len(a.Helpers) == 0 || len(b.Helpers) == 0 || maps.Equal(a.Helpers, b.Helpers)
}

// Older sessions have only rows. An explicit count also detects a missing
// tail there. Infer from all scenarios before applying any display filter.
func readPlan(dir string, rows []Row, blocks int) (sessionPlan, bool, error) {
	var plan sessionPlan
	data, err := os.ReadFile(filepath.Join(dir, "plan.json"))
	legacy := errors.Is(err, os.ErrNotExist)
	switch {
	case legacy:
		for _, r := range rows {
			plan.Blocks = max(plan.Blocks, r.Block+1)
			if !slices.Contains(plan.Scenarios, r.Scenario) {
				plan.Scenarios = append(plan.Scenarios, r.Scenario)
			}
			if !slices.Contains(plan.Contestants, r.Contestant) {
				plan.Contestants = append(plan.Contestants, r.Contestant)
			}
		}
		if blocks > 0 {
			plan.Blocks = blocks
		}
	case err != nil:
		return plan, false, err
	default:
		if err := json.Unmarshal(data, &plan); err != nil {
			return plan, false, fmt.Errorf("%s: plan.json: %w", dir, err)
		}
		for _, name := range plan.Contestants {
			if plan.Binaries[name] == "" {
				return plan, false, fmt.Errorf("%s: missing binary hash for %s", dir, name)
			}
		}
		if blocks > 0 && blocks != plan.Blocks {
			return plan, false, fmt.Errorf("%s: planned %d blocks, requested %d", dir, plan.Blocks, blocks)
		}
	}
	for _, r := range rows {
		if r.Block < 0 || r.Block >= plan.Blocks || r.Attempt < 0 || !slices.Contains(plan.Contestants, r.Contestant) || !slices.Contains(plan.Scenarios, r.Scenario) {
			return plan, false, fmt.Errorf("%s: %s block %d %s attempt %d outside plan", dir, r.Scenario, r.Block, r.Contestant, r.Attempt)
		}
	}
	return plan, legacy, nil
}

type pool struct {
	opts     Options
	rows     []Row
	rates    map[string]float64
	shapes   map[string]int // version of each scenario
	revision string
	versions map[string]string
	sessions []string
	plans    []sessionPlan
}

// PoolReport compares sessions of one race, with all metrics in one family.
func PoolReport(dirs, scenarios []string) (string, error) {
	return Report(dirs, ReportOptions{Scenarios: scenarios})
}

func readPool(dirs []string, config ReportOptions) (*pool, error) {
	p := &pool{rates: map[string]float64{}, shapes: map[string]int{}}
	opts := &p.opts
	opts.WorkDir = "pooled"
	var names []string
	for i, dir := range dirs {
		session, err := readRows(filepath.Join(dir, "rows.jsonl"))
		if err != nil {
			return nil, err
		}
		plan, legacy, err := readPlan(dir, session, config.Blocks)
		if err != nil {
			return nil, err
		}
		start := opts.Blocks
		opts.Blocks += plan.Blocks
		note := fmt.Sprintf("Session %d covers blocks %d to %d.", i+1, start, opts.Blocks-1)
		if i > 0 {
			first := p.plans[0]
			if plan.RTT != first.RTT || plan.Quick != first.Quick || plan.Workload != first.Workload || !maps.Equal(plan.Binaries, first.Binaries) {
				return nil, fmt.Errorf("%s: session differs in delay, quick mode, workload or binaries", dir)
			}
			for _, prior := range p.plans {
				if !sameHelpers(plan, prior) {
					return nil, fmt.Errorf("%s: session has another generator or upstream", dir)
				}
			}
		}
		if legacy {
			note += " Legacy results lack delay, workload and binary checks."
		} else {
			note += fmt.Sprintf(" Order seed %d, RTT %s, quick %t, workload `%s`.", plan.Seed, plan.RTT, plan.Quick, plan.Workload)
		}
		if legacy && config.Blocks == 0 {
			note += " Count inferred from rows. A missing tail is undetectable without -blocks."
		}
		p.sessions = append(p.sessions, note)
		if i == 0 {
			p.revision, p.versions, opts.Budget = session[0].GitRevision, session[0].ToolVersions, session[0].Budget
		}
		for _, name := range plan.Contestants {
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		for _, sc := range plan.Scenarios {
			if len(config.Scenarios) > 0 && !slices.Contains(config.Scenarios, sc) {
				p.sessions = append(p.sessions, fmt.Sprintf("Partial report. Session %d excludes %s.", i+1, sc))
				continue
			}
			if !slices.Contains(opts.Scenarios, sc) {
				opts.Scenarios = append(opts.Scenarios, sc)
			}
		}
		if legacy {
			// Without a schedule, absence cannot prove a scenario was
			// deliberately left out of a follow-up session.
			plan.Scenarios = nil
		}
		p.plans = append(p.plans, plan)
		for _, row := range session {
			if !slices.Contains(opts.Scenarios, row.Scenario) {
				continue
			}
			if row.GitRevision != p.revision || row.Budget != opts.Budget {
				return nil, fmt.Errorf("%s: revision %s with %d vCPU, but the first session has %s with %d", dir, row.GitRevision, row.Budget, p.revision, opts.Budget)
			}
			if version, ok := p.shapes[row.Scenario]; !ok {
				p.shapes[row.Scenario] = row.Version
			} else if version != row.Version {
				return nil, fmt.Errorf("%s: %s is of version %d, but an earlier row of version %d", dir, row.Scenario, max(1, row.Version), max(1, version))
			}
			if row.Scenario != "S7" { // it offers each proxy its own capacity
				if rate, ok := p.rates[row.Scenario]; !ok {
					p.rates[row.Scenario] = row.Rate
				} else if math.Abs(rate-row.Rate) > rate/100 {
					return nil, fmt.Errorf("%s: %s offered %.0f/s, but an earlier session %.0f/s", dir, row.Scenario, row.Rate, rate)
				}
			}
			row.Block += start
			p.rows = append(p.rows, row)
		}
	}
	if len(opts.Scenarios) == 0 {
		return nil, fmt.Errorf("no scenarios matching %v", config.Scenarios)
	}
	for _, sc := range config.Scenarios {
		if !slices.Contains(opts.Scenarios, sc) {
			return nil, fmt.Errorf("no scenario %q", sc)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		opts.Contestants = append(opts.Contestants, Contestant{Name: name})
	}
	return p, nil
}

func (p *pool) render(cmp *stats.Comparison) (string, error) {
	diagnostics, err := p.compareDiagnostics()
	if err != nil {
		return "", err
	}
	win := windowsReport{Note: "sampled in each session, see the rows"}
	for _, c := range p.opts.Contestants {
		if hash := p.plans[0].Binaries[c.Name]; hash != "" {
			p.sessions = append(p.sessions, fmt.Sprintf("Binary of %s has SHA-256 `%s`.", c.Name, hash))
		}
	}
	return strings.Join(p.sessions, "\n\n") + "\n\n" + renderReport(p.opts, "", p.revision, p.versions, p.rates, nil, nil, p.rows, cmp, diagnostics, win, p.renderFailures()), nil
}

func readRows(path string) (rows []Row, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<24)
	for sc.Scan() {
		// Unmarshalling null into a number would silently invent a zero.
		var entry struct {
			Row
			Block   *int                `json:"block"`
			Metrics map[string]*float64 `json:"metrics"`
		}
		if err := json.Unmarshal(sc.Bytes(), &entry); err != nil {
			return nil, fmt.Errorf("%s: row %d: %w", path, len(rows)+1, err)
		}
		if entry.Block == nil {
			return nil, fmt.Errorf("%s: row %d: missing block number", path, len(rows)+1)
		}
		if entry.Unlocked {
			return nil, fmt.Errorf("%s: row %d comes from a run with LAB_NO_LOCK=1. It holds counts and cannot be compared", path, len(rows)+1)
		}
		row := entry.Row
		row.Block = *entry.Block
		row.Metrics = make(map[string]float64, len(entry.Metrics))
		for key, v := range entry.Metrics {
			if v != nil {
				row.Metrics[key] = *v
			}
		}
		// Older rows have the time only as a field.
		if _, ok := row.Metrics[transferSeconds]; !ok && row.Scenario == "S4" && row.WallSeconds > 0 {
			row.Metrics[transferSeconds] = row.WallSeconds
		}
		rows = append(rows, row)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s: no rows", path)
	}
	return rows, nil
}

// A follow-up session can repeat just the scenarios with wide intervals.
// Keep the original pooled IDs, even when one session skips a scenario.
func (p *pool) blockIDs(scenario string) []string {
	plans := p.plans
	if len(plans) == 0 {
		plans = []sessionPlan{{Blocks: p.opts.Blocks}}
	}
	var ids []string
	start := 0
	for _, plan := range plans {
		if plan.Scenarios == nil || slices.Contains(plan.Scenarios, scenario) {
			for i := range plan.Blocks {
				ids = append(ids, strconv.Itoa(start+i))
			}
		}
		start += plan.Blocks
	}
	return ids
}

func (p *pool) compare() (*stats.Comparison, error) {
	input := comparisonInput{}
	if err := input.add("", p, claimMetrics); err != nil {
		return nil, err
	}
	return input.compare(p.opts.Pairs, nil)
}

// compareDiagnostics is apart from compare, so that no claim shares its correction with them.
func (p *pool) compareDiagnostics() (*stats.Comparison, error) {
	input := comparisonInput{}
	if err := input.add("", p, pairedMetrics); err != nil {
		return nil, err
	}
	if len(input.options.Plan) == 0 {
		return nil, nil
	}
	return input.compare(p.opts.Pairs, nil)
}

// Claims from different profiles share a correction, never a pair.
// The profile and scenario are part of every metric key.
type comparisonInput struct {
	samples []stats.Sample
	options stats.Options
}

func (in *comparisonInput) add(prefix string, p *pool, compared func(scenario string, budget int) []string) error {
	o := &in.options
	if o.Plan == nil {
		o.Plan = map[string][]string{}
		o.Margins = map[string]float64{}
		o.HigherBetter = map[string]bool{}
	}
	for _, sc := range p.opts.Scenarios {
		ids := p.blockIDs(sc)
		for _, metric := range compared(sc, p.opts.Budget) {
			key := prefix + sc + "/" + metric
			o.Plan[key] = ids
			o.Margins[key] = metricMargin(metric)
			o.HigherBetter[key] = higherBetterMetric(metric)
		}
	}
	// Keep the full roster even if every value for a contestant is lost.
	for _, c := range p.opts.Contestants {
		in.samples = append(in.samples, stats.Sample{Block: "0", Contestant: c.Name})
	}
	type slot struct {
		scenario, name string
		block          int
	}
	seen := map[slot]bool{}
	over := map[string]map[string]string{}
	for _, sc := range p.opts.Scenarios {
		over[sc] = p.tooManyExcused(sc)
	}
	for _, row := range p.rows {
		if row.Discarded {
			continue
		}
		k := slot{row.Scenario, row.Contestant, row.Block}
		if seen[k] {
			return fmt.Errorf("duplicate retained row for %s block %d %s", k.scenario, k.block, k.name)
		}
		seen[k] = true
		if !row.Valid || over[row.Scenario][row.Contestant] != "" {
			continue
		}
		metrics := map[string]float64{}
		for _, metric := range compared(row.Scenario, p.opts.Budget) {
			if v, ok := row.Metrics[metric]; ok {
				metrics[prefix+row.Scenario+"/"+metric] = v
			}
		}
		in.samples = append(in.samples, stats.Sample{
			Block: strconv.Itoa(row.Block), Contestant: row.Contestant,
			Group: fmt.Sprintf("%d/%s", row.Attempt, row.Mask), Metrics: metrics,
		})
	}
	return nil
}

func (in *comparisonInput) compare(pairs [][2]string, named []string) (*stats.Comparison, error) {
	o := in.options
	o.Resamples, o.Seed = 3000, 1
	o.Pairs, o.NamedMetrics = pairs, named
	return stats.Compare(in.samples, o)
}
