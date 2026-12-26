package env

import "testing"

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
