package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestEachBinaryComesFromItsOwnCommitAndCompiler(t *testing.T) {
	root, bin, out := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=lab", "-c", "user.email=lab", "-c", "commit.gpgsign=false"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func(version, source string) string {
		write(filepath.Join(root, "lab/contestants/blood.json"),
			`{"name":"blood","dir":"port","toolchain":"`+version+`","build":{"release":"(blood --version; cat source; pwd) > $OUT"}}`, 0o644)
		write(filepath.Join(root, "port/source"), source, 0o644)
		git("add", "-A")
		git("commit", "-qm", version)
		return git("rev-parse", "HEAD")
	}
	pin := func(v, want string) string {
		return `{"name":"blood","version":"` + v + `","env":{"BLOOD_TOOLCHAIN":"` + v + `"},"run":"blood --version","want":"` + want + `"}`
	}
	git("init", "-q")
	older, newer, unknown := commit("0.0.28", "old\n"), commit("0.0.30", "new\n"), commit("0.0.31", "next\n")
	write(filepath.Join(root, "lab/toolchains.json"), "["+pin("0.0.28", "blood 0.0.28")+","+pin("0.0.30", "blood 0.0.30")+"]", 0o644)
	write(filepath.Join(bin, "blood"), "#!/bin/sh\necho blood $BLOOD_TOOLCHAIN\n", 0o755)
	t.Setenv("LAB_ROOT", root)
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	write(filepath.Join(cache, "spnego-lab/binaries/blood/left"), "by a build that was killed", 0o644)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

	sources, err := parseSources([]string{"now=blood:" + older, "next=blood:" + newer})
	if err != nil {
		t.Fatal(err)
	}
	bins, err := buildSources(t.Context(), root, out, sources)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(bins, ","), "now=blood@0.0.28:"+out+"/now,next=blood@0.0.30:"+out+"/next"; got != want {
		t.Errorf("bins are %s, want %s", got, want)
	}
	var sums string
	for _, p := range [][2]string{{"now", "blood 0.0.28\nold\n"}, {"next", "blood 0.0.30\nnew\n"}} {
		name, want := p[0], p[1]+filepath.Join(cache, "spnego-lab/binaries/blood/port")+"\n"
		if got, err := os.ReadFile(filepath.Join(out, name)); err != nil || string(got) != want {
			t.Errorf("%s has %q, %v, want %q", name, got, err, want)
		}
		sums += fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(want)), name)
	}
	if got, err := os.ReadFile(filepath.Join(out, "SHA256")); err != nil || string(got) != sums {
		t.Errorf("SHA256 has %q, %v, want %q", got, err, sums)
	}
	if _, err := buildSources(t.Context(), root, filepath.Join(out, "a,b"), sources); err == nil {
		t.Error("a directory that -bins cannot name was accepted")
	}

	refused := func(why, revision string) {
		t.Helper()
		if _, err := buildSources(context.Background(), root, out, []source{{"x", "blood", revision}}); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("revision %s: %v, want an error with %q", revision, err, why)
		}
	}
	refused(`"0.0.31"`, unknown)
	refused("git worktree", "no-such-revision")
	write(filepath.Join(bin, "blood"), "#!/bin/sh\necho blood 0.0.23\n", 0o755)
	refused("blood 0.0.23", newer)
	if left := git("worktree", "list"); strings.Count(left, "\n") != 0 {
		t.Errorf("checkouts are left:\n%s", left)
	}
}

func TestSourcesNeedANameAContestantAndARevision(t *testing.T) {
	for _, bad := range [][]string{nil, {"a"}, {"a=blood"}, {"a=blood:"}, {"=blood:x"}, {"../a=blood:x"}, {"a,b=blood:x"}, {"..=blood:x"}, {".=blood:x"}, {"a=..:x"}, {"a=.:x"}, {"a=/blood:x"}, {"a=blood@../..:x"}, {"a=blood:x", "a=go:y"}, {"SHA256=go:y"}} {
		if got, err := parseSources(bad); err == nil {
			t.Errorf("%q was accepted as %v", bad, got)
		}
	}
}
