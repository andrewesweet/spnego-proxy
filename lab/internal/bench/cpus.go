package bench

import (
	"cmp"
	"os"
)

// The race pins the generator and the upstream to the laptop's E-cores. A machine
// with fewer cores names its own with LAB_GENERATOR_CPUS and LAB_UPSTREAM_CPUS.
// The proxy keeps cores 0 to 3, so neither list may include the ones it uses.
func generatorCPUs() string { return cmp.Or(os.Getenv("LAB_GENERATOR_CPUS"), "8-11") }

func upstreamCPUs() string { return cmp.Or(os.Getenv("LAB_UPSTREAM_CPUS"), "4-7") }

// helperCPUs returns the CPUs of both helpers in one scenario. In S4 the
// generator compares every byte and the upstream only passes them back. So it
// gets two of the upstream's cores, unless somebody has named cores.
func helperCPUs(scenario string) (generator, upstream string) {
	if scenario == "S4" && os.Getenv("LAB_GENERATOR_CPUS") == "" && os.Getenv("LAB_UPSTREAM_CPUS") == "" {
		return "6-11", "4-5"
	}
	return generatorCPUs(), upstreamCPUs()
}
