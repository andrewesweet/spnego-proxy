package bench

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

// helperCPUs are the CPU lists of the generator and the upstream. The proxy has
// the CPUs 0 to 3, so the default lists take none of those.
type helperCPUs struct {
	generator, upstream string
	// In S4 the generator compares every byte and the upstream only passes them
	// back. So it gets CPUs of the upstream, unless somebody has named CPUs.
	bulkGenerator, bulkUpstream string
}

func (h helperCPUs) of(mode load.Mode) string {
	if mode == load.ModeS4 {
		return h.bulkGenerator
	}
	return h.generator
}

// findHelperCPUs chooses the lists for this machine. LAB_GENERATOR_CPUS and
// LAB_UPSTREAM_CPUS name others.
func findHelperCPUs() (helperCPUs, error) {
	online, err := onlineCPUs()
	if err != nil {
		return helperCPUs{}, err
	}
	return chooseHelperCPUs(online, os.Getenv("LAB_GENERATOR_CPUS"), os.Getenv("LAB_UPSTREAM_CPUS"))
}

// chooseHelperCPUs shares the CPUs 4 to 11 between the helpers. With all of them
// the upstream gets 4-7 and the generator 8-11, as on the laptop of the race. A
// larger machine gets the same lists.
func chooseHelperCPUs(online []int, generator, upstream string) (helperCPUs, error) {
	for _, named := range [][2]string{{"LAB_GENERATOR_CPUS", generator}, {"LAB_UPSTREAM_CPUS", upstream}} {
		if named[1] == "" {
			continue
		}
		if err := haveCPUs(online, named[1]); err != nil {
			return helperCPUs{}, fmt.Errorf("%s: %w", named[0], err)
		}
	}
	if generator != "" && upstream != "" {
		return helperCPUs{generator, upstream, generator, upstream}, nil
	}
	var free []int
	for _, cpu := range online {
		if cpu >= 4 && cpu < 12 {
			free = append(free, cpu)
		}
	}
	if len(free) < 2 {
		return helperCPUs{}, fmt.Errorf("the proxy has the CPUs 0-3, and the generator and the upstream need at least one other CPU each, but this machine has only %s. "+
			"Name CPUs with both LAB_GENERATOR_CPUS and LAB_UPSTREAM_CPUS. With -budget 1 the proxy uses only 0 and 2", formatCPUs(online))
	}
	half, quarter := len(free)/2, max(1, len(free)/4)
	h := helperCPUs{formatCPUs(free[half:]), formatCPUs(free[:half]), formatCPUs(free[quarter:]), formatCPUs(free[:quarter])}
	if generator != "" || upstream != "" { // half of the split for S4 could overlap
		if generator != "" {
			h.generator = generator
		} else {
			h.upstream = upstream
		}
		h.bulkGenerator, h.bulkUpstream = h.generator, h.upstream
	}
	return h, nil
}

// checkCPUs refuses a machine on which a run cannot work.
func checkCPUs(budget int) error {
	online, err := onlineCPUs()
	if err != nil {
		return err
	}
	for _, mask := range []string{"A", "B"} {
		if err := haveCPUs(online, maskCPUs(budget, mask)); err != nil {
			return fmt.Errorf("the CPUs of the proxy with -budget %d: %w", budget, err)
		}
	}
	_, err = findHelperCPUs()
	return err
}

func onlineCPUs() ([]int, error) {
	data, err := os.ReadFile("/sys/devices/system/cpu/online")
	if err != nil {
		return nil, err
	}
	return parseCPUs(strings.TrimSpace(string(data)))
}

func haveCPUs(online []int, list string) error {
	want, err := parseCPUs(list)
	if err != nil {
		return err
	}
	for _, cpu := range want {
		if !slices.Contains(online, cpu) {
			return fmt.Errorf("the list %s has the CPU %d, but this machine has only %s", list, cpu, formatCPUs(online))
		}
	}
	return nil
}

// parseCPUs reads a list such as "0,2,4-7".
func parseCPUs(list string) ([]int, error) {
	var cpus []int
	for part := range strings.SplitSeq(list, ",") {
		first, last, isRange := strings.Cut(strings.TrimSpace(part), "-")
		if !isRange {
			last = first
		}
		a, errA := strconv.Atoi(first)
		b, errB := strconv.Atoi(last)
		if errors.Join(errA, errB) != nil || a < 0 || b < a || b > 1<<16 {
			return nil, fmt.Errorf("%q is not a list of CPUs such as 4-7 or 1,3", list)
		}
		for cpu := a; cpu <= b; cpu++ {
			cpus = append(cpus, cpu)
		}
	}
	slices.Sort(cpus)
	return slices.Compact(cpus), nil
}

func formatCPUs(cpus []int) string {
	var parts []string
	for i := 0; i < len(cpus); {
		j := i
		for j+1 < len(cpus) && cpus[j+1] == cpus[j]+1 {
			j++
		}
		part := strconv.Itoa(cpus[i])
		if j > i {
			part += "-" + strconv.Itoa(cpus[j])
		}
		parts = append(parts, part)
		i = j + 1
	}
	return strings.Join(parts, ",")
}
