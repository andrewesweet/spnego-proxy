package bench

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

type helperCPUs struct {
	generator, upstream         string
	bulkGenerator, bulkUpstream string
	named                       bool // the user chose CPUs, so no scenario swaps them
}

// split gives the side that sends most of the bytes most of the CPUs.
func (h helperCPUs) split(scenario string) (generator, upstream string) {
	switch {
	case scenario == "S4" || scenario == "S4up":
		return h.bulkGenerator, h.bulkUpstream
	case scenario == "S4down" && !h.named:
		return h.bulkUpstream, h.bulkGenerator
	}
	return h.generator, h.upstream
}

func findHelperCPUs() (helperCPUs, error) {
	online, err := onlineCPUs()
	if err != nil {
		return helperCPUs{}, err
	}
	return chooseHelperCPUs(online, os.Getenv("LAB_GENERATOR_CPUS"), os.Getenv("LAB_UPSTREAM_CPUS"))
}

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
		return helperCPUs{generator, upstream, generator, upstream, true}, nil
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
	h := helperCPUs{formatCPUs(free[half:]), formatCPUs(free[:half]), formatCPUs(free[quarter:]), formatCPUs(free[:quarter]), false}
	if generator != "" || upstream != "" {
		if generator != "" {
			h.generator = generator
		} else {
			h.upstream = upstream
		}
		h.bulkGenerator, h.bulkUpstream, h.named = h.generator, h.upstream, true
	}
	return h, nil
}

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
