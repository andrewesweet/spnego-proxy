package main

import "testing"

func TestRunDispatch(t *testing.T) {
	if code := run([]string{"no-such-command"}); code != 2 {
		t.Fatalf("unknown command exit = %d, want 2", code)
	}
	if code := run([]string{"help"}); code != 0 {
		t.Fatalf("help exit = %d, want 0", code)
	}
	if code := run([]string{"upstream", "-no-such-flag"}); code != 2 {
		t.Fatalf("upstream bad flag exit = %d, want 2", code)
	}
}
