package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseBins(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "proxy")
	if err := os.WriteFile(bin, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := parseBins("old=" + bin + ", new=" + bin)
	if err != nil || len(got) != 2 || got[0].Name != "old" || got[1].Name != "new" || got[1].Bin != bin {
		t.Fatalf("parseBins = %+v, %v", got, err)
	}
	for _, bad := range []string{bin, "=" + bin, "old=", "a=" + bin + ",a=" + bin, "a=" + bin + "-missing", "a=" + filepath.Dir(bin)} {
		if _, err := parseBins(bad); err == nil {
			t.Errorf("parseBins(%q) gave no error", bad)
		}
	}
}
