package env

import (
	"net"
	"testing"
)

func TestFreePortIsClaimed(t *testing.T) {
	for range 20 {
		p, err := FreePort()
		if err != nil {
			t.Fatal(err)
		}
		if p < portLow || p >= portHigh {
			t.Fatalf("port %d is outside %d-%d", p, portLow, portHigh)
		}
		if claimPort(p) {
			t.Fatalf("port %d could be claimed twice", p)
		}
	}
}

// A long referee or mutant run starts thousands of short-lived servers.
func TestStoppedServersReleasePorts(t *testing.T) {
	k := startKDC(t)
	p, _ := startProxyFor(t, k, Limits{Workers: 1}, nil)
	addr, err := net.ResolveTCPAddr("tcp", p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{addr.Port, k.port} {
		if _, ok := claims.Load(port); !ok {
			t.Errorf("live server did not reserve port %d", port)
		}
	}
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := k.Stop(); err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{addr.Port, k.port} {
		if _, ok := claims.Load(port); ok {
			t.Errorf("stopped server still reserves port %d", port)
		}
	}
}
