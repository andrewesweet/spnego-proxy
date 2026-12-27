package trace

import (
	"context"
	"slices"
	"time"
)

// shrinkAll looks for a shorter scenario for each fault. Every round plays all
// candidates of all faults at once, each three times, because a race need not
// show every time, and gives them to TLC together.
func shrinkAll(ctx context.Context, rig *Rig, opt SuiteOptions, faults []*Fault) error {
	const maxFaults, rounds, tries = 8, 6, 3
	const budget = 25 * time.Second
	started := time.Now()
	todo := faults[:min(len(faults), maxFaults)]
	busy := make([]bool, len(todo))
	for i := range busy {
		busy[i] = true
	}
	for round := 0; round < rounds && time.Since(started) < budget; round++ {
		var list []*Scenario
		var owner []int
		for i, f := range todo {
			if !busy[i] {
				continue
			}
			for _, c := range smaller(f.Best.Record.Scenario) {
				for range tries {
					list, owner = append(list, c), append(owner, i)
				}
			}
		}
		if len(list) == 0 {
			break
		}
		js, err := playAndJudge(ctx, rig, opt, list)
		if err != nil {
			return err
		}
		for i := range busy {
			busy[i] = false
		}
		for n, j := range js {
			f := todo[owner[n]]
			if !f.same(j) {
				continue
			}
			if weight(j.Record.Scenario) < weight(f.Best.Record.Scenario) {
				f.Shrunk += len(f.Best.Record.Scenario.Steps) - len(j.Record.Scenario.Steps)
				f.Best, busy[owner[n]] = j, true
			}
		}
	}
	// How often does the shortest scenario show the fault again?
	const again = 5
	var list []*Scenario
	for _, f := range todo {
		for range again {
			list = append(list, f.Best.Record.Scenario)
		}
	}
	if len(list) == 0 {
		return nil
	}
	js, err := playAndJudge(ctx, rig, opt, list)
	if err != nil {
		return err
	}
	for n, j := range js {
		f := todo[n/again]
		f.Best.Attempts++
		if f.same(j) {
			f.Best.Again++
		}
	}
	return nil
}

func playAndJudge(ctx context.Context, rig *Rig, opt SuiteOptions, list []*Scenario) ([]*Judgement, error) {
	recs, err := rig.Run(ctx, list)
	if err != nil {
		return nil, err
	}
	return Judge(ctx, opt.TLC, recs, opt.LimitF, opt.Known)
}

// same reports whether a run shows this fault and not another one.
func (f *Fault) same(j *Judgement) bool {
	if j.Verdict != Rejected {
		return false
	}
	key, _ := j.signature()
	return key == f.key
}

// weight orders scenarios by how much a reader has to take in.
func weight(s *Scenario) int {
	w := 100 * len(s.Steps)
	for _, st := range s.Steps {
		if st.Gap != 0 {
			w += 3
		}
		if st.Fin {
			w += 5
		}
		if st.N > 1 {
			w += 2
		}
		if st.N > 10 {
			w += 2
		}
	}
	for _, on := range []bool{s.Early > 0, s.UpText != "", s.Split, s.EndEarly, s.Limits, s.Link != "plain", s.Off} {
		if on {
			w += 20
		}
	}
	return w
}

// smaller returns the scenarios that are one simplification away.
func smaller(s *Scenario) []*Scenario {
	var out []*Scenario
	try := func(change func(*Scenario)) {
		c := s.clone()
		change(c)
		if weight(c) < weight(s) {
			out = append(out, c)
		}
	}
	for i := range s.Steps {
		try(func(c *Scenario) {
			gone := c.Steps[i]
			c.Steps = slices.Delete(c.Steps, i, i+1)
			if i < len(c.Steps) && c.Steps[i].Wait == "" {
				c.Steps[i].Wait = gone.Wait
			}
		})
	}
	try(func(c *Scenario) { c.Early, c.UpText = 0, "" })
	try(func(c *Scenario) { c.Split = false })
	try(func(c *Scenario) { c.EndEarly = false })
	try(func(c *Scenario) { c.Limits = false })
	try(func(c *Scenario) { c.Link = "plain" })
	try(func(c *Scenario) {
		for i := range c.Steps {
			c.Steps[i].Gap = 0
		}
	})
	if !s.Block {
		try(func(c *Scenario) {
			for i := range c.Steps {
				c.Steps[i].N = min(c.Steps[i].N, 1)
			}
		})
		try(func(c *Scenario) {
			for i := range c.Steps {
				c.Steps[i].N = min(c.Steps[i].N, 10)
			}
		})
	}
	return out
}
