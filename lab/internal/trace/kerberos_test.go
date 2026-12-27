package trace

import "testing"

func TestKDCErrorReadsBack(t *testing.T) {
	if m := readKDCMessage(kdcError(24, "R", "text")); m.kind != "error" || m.code != 24 {
		t.Errorf("an error that was made reads as %+v", m)
	}
}
