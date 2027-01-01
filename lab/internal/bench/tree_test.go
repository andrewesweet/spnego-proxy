package bench

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestHelpersComeFromTheTreeOfTheLab(t *testing.T) {
	root := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=lab", "-c", "user.email=lab@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what, built, wantTree string) {
		t.Helper()
		var settings []debug.BuildSetting
		if built != "" {
			settings = []debug.BuildSetting{{Key: "vcs.revision", Value: built}}
		}
		err := sameTree(t.Context(), root, settings)
		if wantTree == "" {
			if err != nil {
				t.Errorf("%s: %v", what, err)
			}
			return
		}
		var other *OtherTree
		if !errors.As(err, &other) || !strings.HasPrefix(other.Tree, wantTree) || built != "" && other.Lab != built {
			t.Errorf("%s: got %v, want a lab of %q and a tree of %q", what, err, built, wantTree)
		}
	}

	check("no repository", "r1", "an unknown revision")
	git("init", "-q")
	write(".gitignore", "results/\n")
	write("lab/loadgen.go", "old")
	write("ports/proxy", "old")
	git("add", "-A")
	git("commit", "-qm", "old")
	old := git("rev-parse", "HEAD")
	check("the same revision", old, "")
	check("a lab without a revision", "", old)
	write("ports/proxy", "new")
	write("lab/results/rows.jsonl", "{}")
	check("a change outside lab/ and a result", old, "")
	write("lab/loadgen.go", "new")
	check("a changed file", old, old+" with changes")
	git("add", "-A")
	check("a staged file", old, old+" with changes")
	git("commit", "-qm", "new")
	check("another revision", old, git("rev-parse", "HEAD"))
	write("lab/new/extra.go", "new")
	check("a new file", git("rev-parse", "HEAD"), git("rev-parse", "HEAD")+" with changes")
}
