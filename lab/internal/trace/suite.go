package trace

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// SuiteOptions describe one call of lab trace.
type SuiteOptions struct {
	Bin     string
	Env     map[string]string
	Args    []string
	Area    string
	Seed    uint64
	Count   int
	Only    int
	Replay  string
	Out     string
	Jobs    int
	LimitF  time.Duration
	Links   []string // direct, plain, tls13, tls12
	Known   []Difference
	Shrink  bool
	Verbose bool

	rough bool // judge fast, for a result that is judged again
	TLC   *TLC
}

// SetKnown chooses the known differences by id.
func (o *SuiteOptions) SetKnown(list string) error {
	all := slices.Concat(Differences, BreakerDifferences)
	switch list {
	case "all":
		o.Known = slices.DeleteFunc(all, func(d Difference) bool { return d.Off })
		return nil
	case "none", "":
		o.Known = nil
		return nil
	}
	for _, id := range strings.Split(list, ",") {
		if id == "all" {
			if err := o.SetKnown(id); err != nil {
				return err
			}
			continue
		}
		i := slices.IndexFunc(all, func(d Difference) bool { return d.ID == id })
		if i < 0 {
			return fmt.Errorf("unknown difference %q", id)
		}
		o.Known = append(o.Known, all[i])
	}
	return nil
}

// Report sums up a run.
type Report struct {
	Area     string           `json:"area"`
	Seed     uint64           `json:"seed"`
	Total    int              `json:"total"`
	Counts   map[string]int   `json:"counts"`
	KnownIDs map[string]int   `json:"known,omitempty"`
	States   map[string]int   `json:"states"`
	Faults   []*Fault         `json:"faults,omitempty"`
	Unsure   []*Judgement     `json:"undecided,omitempty"`
	Leaks    []string         `json:"leaks,omitempty"`
	Notes    []string         `json:"notes,omitempty"`
	Errors   []string         `json:"errors,omitempty"`
	Times    map[string]int64 `json:"milliseconds"`
	TLCRuns  int              `json:"tlc_runs"`
	Distinct int              `json:"tlc_states"`

	order   []string
	verbose bool
	long    []lasted
	shown   []*Judgement // accepted, but asked for alone
}

// Fault is one kind of rejection, with the shortest scenario that shows it.
type Fault struct {
	Rule   string     `json:"rule"`
	Layer  string     `json:"layer"`
	Text   string     `json:"text"`
	Count  int        `json:"count"`
	First  int        `json:"first"` // index of the first scenario that shows it
	Best   *Judgement `json:"best"`
	Shrunk int        `json:"shrunk"` // steps that shrinking took away

	key string // the signature
}

type lasted struct {
	index int
	took  time.Duration
}

// maxUndecided is the share of undecided runs that a run may have.
const maxUndecided = 0.05

// ExitCode is 0 accepted, 1 rejected, 2 tool error, 3 too much undecided.
func (r *Report) ExitCode() int {
	switch {
	case len(r.Errors) > 0 || r.Counts[ToolError] > 0:
		return 2
	case r.Counts[Rejected] > 0 || len(r.Leaks) > 0:
		return 1
	case float64(r.Counts[Undecided]) > maxUndecided*float64(r.Total):
		return 3
	}
	return 0
}

// slowest names the scenarios that took longest, because the run waits for them.
func (r *Report) slowest() string {
	var words []string
	for _, l := range r.long[:min(3, len(r.long))] {
		words = append(words, fmt.Sprintf("number %d %.1f s", l.index, l.took.Seconds()))
	}
	return strings.Join(words, ", ")
}

func (r *Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d scenarios, seed %d: %d accepted, %d rejected, %d undecided, %d tool errors\n",
		r.Area, r.Total, r.Seed, r.Counts[Accepted], r.Counts[Rejected], r.Counts[Undecided], r.Counts[ToolError])
	fmt.Fprintf(&b, "time: record %.1f s, judge %.1f s, shrink %.1f s; TLC: %d runs, %d states\n",
		float64(r.Times["record"])/1000, float64(r.Times["judge"])/1000, float64(r.Times["shrink"])/1000, r.TLCRuns, r.Distinct)
	fmt.Fprintf(&b, "longest scenarios: %s\n", r.slowest())
	b.WriteString("\nscenarios that reached a state:\n")
	for _, s := range r.order {
		fmt.Fprintf(&b, "  %5d  %s\n", r.States[s], s)
	}
	for _, d := range slices.Concat(Differences, BreakerDifferences) {
		if n := r.KnownIDs[d.ID]; n > 0 {
			fmt.Fprintf(&b, "\nknown difference %s in %d scenarios: %s, %s\n", d.ID, n, d.Rule, d.Text)
		}
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "\nnote: %s\n", n)
	}
	for _, f := range r.Faults {
		j := f.Best
		s := j.Record.Scenario
		fmt.Fprintf(&b, "\nREJECTED %s by the %s check, in %d scenarios, first in number %d\n  %s\n", f.Rule, f.Layer, f.Count, f.First, f.Text)
		fmt.Fprintf(&b, "  shortest: -seed %d -only %d, %s\n", s.Seed, s.Index, s.describe())
		for i, st := range s.Steps {
			fmt.Fprintf(&b, "    %d. %s\n", i+1, st)
		}
		if j.Attempts > 0 {
			fmt.Fprintf(&b, "  the shortest scenario was rejected in %d of %d further runs\n", j.Again, j.Attempts)
		}
		b.WriteString(j.events())
	}
	if len(r.Unsure) > 0 {
		b.WriteString("\nundecided:\n")
		for _, j := range r.Unsure {
			for _, f := range j.Findings {
				fmt.Fprintf(&b, "  number %d: %s %s\n", j.Record.Scenario.Index, f.Rule, f.Text)
			}
			if r.verbose {
				b.WriteString(j.events())
			}
		}
	}
	for _, j := range r.shown {
		fmt.Fprintf(&b, "\naccepted, number %d:\n%s", j.Record.Scenario.Index, j.events())
	}
	for _, l := range r.Leaks {
		fmt.Fprintf(&b, "\nREJECTED %s\n", l)
	}
	for _, e := range r.Errors {
		fmt.Fprintf(&b, "\nTOOL ERROR %s\n", e)
	}
	return b.String()
}

func (s *Scenario) describe() string {
	if s.Mode == "breaker" {
		out := fmt.Sprintf("N = %d, the password file holds: %s", s.Threshold, s.First)
		if s.Tries > 0 {
			out += fmt.Sprintf(", M = %d", s.Tries)
		}
		if s.Life > 0 {
			out += fmt.Sprintf(", tickets of %d s", s.Life)
		}
		if s.Setup {
			out += ", S on"
		}
		return out
	}
	out := s.Mode + " " + s.Link + ", request " + s.Request + ", far side: " + s.Far
	if s.Off {
		out += ", R and T off"
	}
	if s.Early > 0 {
		out += fmt.Sprintf(", %d bytes with the CONNECT", s.Early)
	}
	if s.EndEarly {
		out += ", FIN with the CONNECT"
	}
	if s.Split {
		out += ", CONNECT in two pieces"
	}
	if s.Setup {
		out += ", S on"
	}
	if s.Now {
		out += ", D = 0"
	}
	if s.Hold > 0 {
		out += fmt.Sprintf(", CONNECT %v after the connection", s.Hold)
	}
	if s.Crowd > 0 {
		out += fmt.Sprintf(", %d clients before it and as many places", s.Crowd)
	}
	return out
}

// events prints the record with a mark at the event that no behaviour of the
// model explains.
func (j *Judgement) events() string {
	var b strings.Builder
	for _, f := range j.Findings {
		fmt.Fprintf(&b, "  %s %s at %.1f ms: %s\n", f.Verdict, f.Rule, float64(f.At.Microseconds())/1000, f.Text)
	}
	for i, e := range j.Record.Events {
		mark := " "
		if i+1 == j.Unmet {
			mark = ">"
		}
		fmt.Fprintf(&b, "  %s %s\n", mark, e)
	}
	return b.String()
}

// RunSuite plays and judges the scenarios.
func RunSuite(ctx context.Context, opt SuiteOptions) (*Report, error) {
	generate, states, reached := Generate, States, coverage
	switch opt.Area {
	case "tunnel":
	case "breaker":
		generate, states, reached = GenerateBreaker, BreakerStates, breakerCoverage
	default:
		return nil, fmt.Errorf("unknown area %q", opt.Area)
	}
	if opt.Out != "" {
		if err := os.MkdirAll(opt.Out, 0o755); err != nil {
			return nil, err
		}
	}
	var list []*Scenario
	switch {
	case opt.Replay != "":
		s, err := loadScenario(opt.Replay)
		if err != nil {
			return nil, err
		}
		if opt.Count == 0 {
			opt.Count = 3
		}
		for range opt.Count {
			list = append(list, s.clone())
		}
		opt.Shrink = false
	default:
		if opt.Count == 0 {
			opt.Count = map[string]int{"tunnel": tunnelCount, "breaker": breakerCount}[opt.Area]
			if opt.Only >= 0 {
				opt.Count = 3
			}
		}
		for i := range opt.Count {
			if opt.Only < 0 {
				list = append(list, generate(opt.Seed, i, opt.focus()))
			}
		}
		if opt.Only >= 0 {
			for range opt.Count {
				list = append(list, generate(opt.Seed, opt.Only, opt.focus()))
			}
		}
	}
	rig, err := opt.start(ctx)
	if err != nil {
		return nil, err
	}
	defer rig.Close()
	r := &Report{Area: opt.Area, Seed: opt.Seed, Total: len(list), Counts: map[string]int{}, KnownIDs: map[string]int{},
		States: map[string]int{}, Times: map[string]int64{}, order: states, verbose: opt.Verbose}
	started := time.Now()
	recs, err := rig.Run(ctx, list)
	r.Times["record"] = time.Since(started).Milliseconds()
	if err != nil {
		r.Errors = append(r.Errors, err.Error())
	}
	for _, rec := range recs {
		if rec != nil && len(rec.Events) > 0 {
			r.long = append(r.long, lasted{rec.Scenario.Index, rec.Events[len(rec.Events)-1].T})
		}
	}
	slices.SortFunc(r.long, func(a, b lasted) int { return cmp.Compare(b.took, a.took) })
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	switch g := rig.(type) {
	case *Rig:
		r.Leaks, r.Notes = g.Leaks, g.Notes
	case *BreakerRig:
		r.Leaks, r.Notes = g.Leaks, g.Notes
	}
	started = time.Now()
	js, err := opt.judge(ctx, recs)
	r.Times["judge"] = time.Since(started).Milliseconds()
	if err != nil {
		r.Errors = append(r.Errors, err.Error())
		return r, nil
	}
	faults := map[string]*Fault{}
	for i, j := range js {
		r.Counts[j.Verdict]++
		for _, k := range j.Known {
			r.KnownIDs[k]++
		}
		if j.Record != nil && j.Record.Void == "" {
			for s := range reached(j.Record) {
				r.States[s]++
			}
		}
		switch j.Verdict {
		case Accepted:
			if opt.Verbose && len(js) == 1 {
				r.shown = append(r.shown, j)
			}
		case Undecided:
			r.Unsure = append(r.Unsure, j)
		case ToolError:
			if len(r.Errors) < 10 { // the first ones say enough
				text := fmt.Sprintf("scenario %d: %s", i, j.Findings[len(j.Findings)-1].Text)
				if opt.Verbose && j.Record != nil {
					text += "\n" + j.events()
				}
				r.Errors = append(r.Errors, text)
			}
		case Rejected:
			key, text := j.signature()
			f := faults[key]
			if f == nil {
				f = &Fault{Rule: strings.Join(j.Rules(), ", "), Layer: j.Layer, Text: text, First: i, Best: j, key: key}
				faults[key] = f
				r.Faults = append(r.Faults, f)
			}
			f.Count++
			if len(j.Record.Scenario.Steps) < len(f.Best.Record.Scenario.Steps) {
				f.Best = j
			}
		}
		if opt.Out != "" && j.Verdict != Accepted && j.Record != nil {
			if err := j.save(filepath.Join(opt.Out, fmt.Sprintf("%s-%d-%d.json", opt.Area, opt.Seed, i))); err != nil {
				return nil, err
			}
		}
	}
	if opt.Shrink {
		started = time.Now()
		if err := shrinkAll(ctx, rig, opt, r.Faults); err != nil {
			r.Errors = append(r.Errors, "shrink: "+err.Error())
		}
		r.Times["shrink"] = time.Since(started).Milliseconds()
	}
	if opt.Out != "" {
		for i, f := range r.Faults {
			if err := f.Best.save(filepath.Join(opt.Out, fmt.Sprintf("%s-%d-fault%d.json", opt.Area, opt.Seed, i+1))); err != nil {
				return nil, err
			}
		}
	}
	r.TLCRuns, r.Distinct = opt.TLC.Runs, opt.TLC.States
	return r, nil
}

// player plays scenarios. There is one for each area.
type player interface {
	Run(context.Context, []*Scenario) ([]*Record, error)
	Close()
}

func (o SuiteOptions) start(ctx context.Context) (player, error) {
	opt := Options{Bin: o.Bin, Env: o.Env, Args: o.Args, LimitF: o.LimitF, Jobs: o.Jobs, Known: o.Known}
	if o.Area == "breaker" {
		return NewBreakerRig(ctx, opt)
	}
	return NewRig(ctx, opt)
}

func (o SuiteOptions) judge(ctx context.Context, recs []*Record) ([]*Judgement, error) {
	if o.Area == "breaker" {
		last := wide
		if o.rough {
			last = middle
		}
		return JudgeBreaker(ctx, o.TLC, recs, o.Known, last)
	}
	return Judge(ctx, o.TLC, recs, o.LimitF, o.Known)
}

func (o SuiteOptions) focus() Focus {
	var f Focus
	for _, l := range o.Links {
		if l == "direct" {
			f.Modes = append(f.Modes, "direct")
		} else {
			f.Links = append(f.Links, l)
			if !slices.Contains(f.Modes, "upstream") {
				f.Modes = append(f.Modes, "upstream")
			}
		}
	}
	return f
}

// signature is what makes two rejections the same fault: the first broken rule
// and what is wrong, without numbers.
func (j *Judgement) signature() (key, text string) {
	for _, f := range j.Findings {
		if f.Verdict == Rejected {
			key = f.Rule + numbers.ReplaceAllString(strings.Split(f.Text, ", but")[0], "")
			return key, f.Text
		}
	}
	return "", ""
}

// numbers does not match the names of answers, like <200cl>.
var numbers = regexp.MustCompile(`\b[0-9.]+(ms|s)?\b`)

func (j *Judgement) save(path string) error {
	data, err := json.MarshalIndent(j, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// loadScenario reads a scenario from its own file or from a saved verdict.
func loadScenario(path string) (*Scenario, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var j struct {
		Record struct {
			Scenario *Scenario `json:"scenario"`
		} `json:"record"`
	}
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, err
	}
	s := j.Record.Scenario
	if s == nil {
		s = &Scenario{}
		if err := json.Unmarshal(data, s); err != nil {
			return nil, err
		}
	}
	if s.Minus {
		return nil, errors.New("negative drain time is now a startup error (HTTP-10), not a tunnel scenario")
	}
	if s.Mode == "" || s.Request == "" {
		return nil, errors.New("no scenario in " + path)
	}
	return s, nil
}
