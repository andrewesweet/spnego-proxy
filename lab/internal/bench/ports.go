package bench

import (
	"fmt"
	"os"
	"strings"
)

const (
	portRange = "/proc/sys/net/ipv4/ip_local_port_range"
	manyPorts = "1024 65535"

	// Each loopback address that the generator uses has all ports for itself. A proxy has only its own address.
	manySources = 4
)

func needsManyPorts(scenario string) bool {
	return os.Getenv("LAB_NET") == "private" && (scenario == "S2max" || loadLevels[scenario].of == "S2")
}

// widenPorts gives new connections more ports until the returned function is called. Linux may use a port of a closed
// connection to the same address again only after a second, and it looks through one half of the range first. With the
// usual 28,000 ports that half is full at 14,000 tunnels/s, and each connect of the generator and of the proxy then
// searches all of it. Only the lab's own network namespace is changed.
func widenPorts(scenario string) (restore func(), err error) {
	if !needsManyPorts(scenario) {
		return func() {}, nil
	}
	old, err := os.ReadFile(portRange)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(portRange, []byte(manyPorts), 0); err != nil {
		return nil, fmt.Errorf("more ports for %s: %w", scenario, err)
	}
	return func() { _ = os.WriteFile(portRange, []byte(strings.TrimSpace(string(old))), 0) }, nil
}
