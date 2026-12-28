package main

import "testing"

func TestConformWorkersNeedsAContestant(t *testing.T) {
	for _, args := range [][]string{
		{"-bin", "/bin/true", "-workers", "1"},
		{"-c", "go", "-workers", "0"},
		{"-c", "nobody", "-bin", "/bin/true", "-workers", "1"},
	} {
		t.Setenv("LAB_NO_LOCK", "1")
		if code := runConform(args); code != 2 {
			t.Errorf("%v: exit code %d, want 2", args, code)
		}
	}
}
