package bench

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	portRange = "/proc/sys/net/ipv4/ip_local_port_range"
	manyPorts = "1024 65535"

	// Each loopback address that the generator uses has all ports for itself. A proxy has only its own address.
	manySources = 4
	bindProbes  = 10
	slowBind    = 500 * time.Microsecond
)

func needsManyPorts(scenario string) bool {
	return os.Getenv("LAB_NET") == "private" && (scenario == "S2max" || loadLevels[scenario].of == "S2")
}

// timeBinds returns the milliseconds of n calls of bind() to a loopback address. A filter of WSL makes each of them slow.
func timeBinds(n int) ([]float64, error) {
	took := make([]float64, 0, n)
	for range n {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		began := time.Now()
		err = syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 2}})
		took = append(took, ms(time.Since(began)))
		_ = syscall.Close(fd)
		if err != nil {
			return nil, err
		}
	}
	return took, nil
}

// sourcesFor chooses how many addresses the tunnels come from. Another address than the usual one costs a bind() for each tunnel.
func sourcesFor(binds []float64) (sources int, medianMs float64) {
	medianMs, _, _ = medianValues(binds)
	if medianMs <= ms(slowBind) {
		return manySources, medianMs
	}
	return 1, medianMs
}

func renderSources(b *strings.Builder, rows []Row) {
	slowest := 0.0
	for _, row := range rows {
		if row.Sources == 1 {
			slowest = max(slowest, row.BindMs)
		}
	}
	if slowest > 0 {
		fmt.Fprintf(b, "- New tunnels came from one address and not from %d, because one bind() takes %.2f ms on this machine. From about 32,000 tunnels/s on the generator has to search for a free port too\n", manySources, slowest)
	}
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
