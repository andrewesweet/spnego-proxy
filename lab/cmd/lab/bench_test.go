package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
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

func TestBenchRefusesHelpersOfAnotherTree(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "lab", "contestants"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	t.Setenv("LAB_NO_LOCK", "1")
	t.Setenv(netEnv, "host")
	for _, allowed := range []bool{false, true} {
		if tree, err := helperTree(t.Context(), root, allowed); (err == nil) != allowed || (tree != "") != allowed {
			t.Errorf("allowed=%t: tree %q, %v", allowed, tree, err)
		}
		args := []string{"-c", "go", "-scenarios", "S8"}
		if allowed {
			args = append(args, "-other-tree")
		}
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		stderr := os.Stderr
		os.Stderr = w
		code := runBench(args)
		os.Stderr = stderr
		w.Close()
		said, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if refused := strings.Contains(string(said), "give -other-tree"); code == 0 || refused == allowed || strings.Contains(string(said), "not defined") {
			t.Errorf("-other-tree=%t: code %d: %s", allowed, code, said)
		}
	}
}
