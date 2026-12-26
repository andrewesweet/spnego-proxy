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
