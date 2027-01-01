package bench

import (
	"fmt"
	"slices"
	"strings"
)

const (
	maxGuestSeconds = 0.5
	maxRunRepeats   = 2
)

var repeatedScenarios = []string{"S1", "S2", "S6", "S1bulk", "S1light", "S1mid", "S1high", "S2light", "S2mid", "S2high"}

// otherLoad is all that may decide whether a run is repeated. A result must never get in here.
type otherLoad struct {
	scenario     string
	cores        float64
	guestSeconds float64
}

func (row *Row) otherLoad() otherLoad {
	return otherLoad{row.Scenario, row.OtherCPUCores, row.OtherCPUSeconds}
}

// hit leaves a load of more than maxOtherCores to the rule that repeats the whole block.
func (o otherLoad) hit() bool {
	return slices.Contains(repeatedScenarios, o.scenario) && o.guestSeconds >= maxGuestSeconds && o.cores <= maxOtherCores
}

// repeatHits runs a program until the load of others leaves it alone. The last row counts, the others are discarded.
func repeatHits(run func() Row) []Row {
	var rows []Row
	for repeat := 0; ; repeat++ {
		row := run()
		row.Repeat = repeat
		hit := row.otherLoad().hit() && !row.Unlocked
		row.Discarded = hit && repeat < maxRunRepeats
		row.CountsThoughHit = hit && !row.Discarded
		rows = append(rows, row)
		if !row.Discarded {
			return rows
		}
	}
}

func renderRepeats(b *strings.Builder, opts Options, rows []Row) {
	repeated := slices.DeleteFunc(slices.Clone(opts.Scenarios), func(sc string) bool { return !slices.Contains(repeatedScenarios, sc) })
	if len(repeated) == 0 {
		return
	}
	fmt.Fprintf(b, "- Runs of %s that were hit by %.1f or more CPU seconds of other processes in the guest and run again at once, at most %d times. The load of others alone decides:\n\n",
		strings.Join(repeated, ", "), maxGuestSeconds, maxRunRepeats)
	fmt.Fprintf(b, "| Program | Runs | Repeats | Still hit after the last repeat, and counted |\n|---|---:|---:|---:|\n")
	for _, c := range opts.Contestants {
		var runs, repeats, hit int
		for _, row := range rows {
			if row.Contestant != c.Name || !slices.Contains(repeatedScenarios, row.Scenario) {
				continue
			}
			runs++
			if row.Repeat > 0 {
				repeats++
			}
			if row.CountsThoughHit && !row.Discarded {
				hit++
			}
		}
		fmt.Fprintf(b, "| %s | %d | %d | %d |\n", c.Name, runs, repeats, hit)
	}
	b.WriteString("\n")
}
