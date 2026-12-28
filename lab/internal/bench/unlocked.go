package bench

import (
	"fmt"
	"slices"
)

// unlockedCores is the most that a run without the lock may use, all of its
// processes together. More from outside disturbs the run that has the lock, see
// maxOtherCores.
const unlockedCores = 1.0

// Check refuses options that cannot work on this machine, or not without the lock.
func Check(opts Options) error {
	if err := checkCPUs(max(opts.Budget, 1)); err != nil {
		return err
	}
	if !opts.Unlocked {
		return nil
	}
	if len(opts.Pairs) > 0 {
		return fmt.Errorf("-pairs asks for a comparison, and a run with LAB_NO_LOCK=1 only counts")
	}
	for _, sc := range opts.Scenarios {
		rate := map[string]string{"S1": "S1", "S2": "S2", "S6": "S1"}[sc] // whose rate the scenario takes
		switch {
		case rate != "":
			if opts.FixedRates[rate] <= 0 {
				return fmt.Errorf("%s with LAB_NO_LOCK=1 needs -rate-s%s, because the search for a rate loads the machine", sc, rate[1:])
			}
		case !slices.Contains([]string{"S5", "S8"}, sc):
			return fmt.Errorf("%s loads the proxy as much as it can and needs the lock. LAB_NO_LOCK=1 is for S1, S2 and S6 at a fixed rate, S5 and S8", sc)
		}
	}
	return nil
}

func (row *Row) markUnlocked() {
	row.Unlocked = true
	if row.WallSeconds <= 0 {
		return
	}
	if cores := (row.ProxyCPU + row.GeneratorCPU + row.UpstreamCPU) / row.WallSeconds; cores > unlockedCores {
		invalidate(row, fmt.Sprintf("used %.2f cores, and a run with LAB_NO_LOCK=1 may use %g; choose a lower rate", cores, unlockedCores))
	}
}
