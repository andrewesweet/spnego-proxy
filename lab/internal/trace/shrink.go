package trace

import (
	"context"
	"slices"
	"time"
)

func shrinkAll(ctx context.Context, rig player, opt SuiteOptions, faults []*Fault) error {
	const maxFaults, rounds = 8, 6
	const budget, patience = 25 * time.Second, 40 * time.Second
	tries, rough := 3, opt
	if opt.Area == "breaker" {
		tries, rough.rough = 1, true
	}
	started := time.Now()
	limited, stop := context.WithTimeout(ctx, patience)
	defer stop()
	todo := faults[:min(len(faults), maxFaults)]
	busy, first := make([]bool, len(todo)), make([]*Judgement, len(todo))
	for i := range busy {
		busy[i], first[i] = true, todo[i].Best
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
		js, err := playAndJudge(limited, rig, rough, list)
		if limited.Err() != nil && ctx.Err() == nil {
			break
		}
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
	for i, f := range todo {
		if f.Best.Again == 0 && f.Best != first[i] {
			f.Best, f.Shrunk = first[i], 0
		}
	}
	return nil
}

func playAndJudge(ctx context.Context, rig player, opt SuiteOptions, list []*Scenario) ([]*Judgement, error) {
	recs, err := rig.Run(ctx, list)
	if err != nil {
		return nil, err
	}
	return opt.judge(ctx, recs)
}

func (f *Fault) same(j *Judgement) bool {
	if j.Verdict != Rejected {
		return false
	}
	key, _ := j.signature()
	return key == f.key
}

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

func smaller(s *Scenario) []*Scenario {
	var out []*Scenario
	try := func(change func(*Scenario)) {
		c := s.clone()
		change(c)
		if weight(c) < weight(s) {
			out = append(out, c)
		}
	}
	if half := len(s.Steps) / 2; half > 1 {
		try(func(c *Scenario) { c.Steps = c.Steps[:half] })
		try(func(c *Scenario) { c.Steps = c.Steps[half:] })
		try(func(c *Scenario) { c.Steps = c.Steps[:half+half/2] })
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
