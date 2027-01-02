package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func init() {
	register("binaries", runBinaries)
}

// fileName keeps a name from the command line inside the directory that it is joined to.
var fileName = regexp.MustCompile(`^\w[\w.@-]*$`)

type source struct{ name, contestant, revision string }

func runBinaries(args []string) int {
	fs := flag.NewFlagSet("binaries", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: lab binaries -out DIR name=contestant:revision ...")
		fs.PrintDefaults()
	}
	out := fs.String("out", "", "directory for the release binaries and their SHA256 file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	sources, err := parseSources(fs.Args())
	if err == nil && *out == "" {
		err = errors.New("-out is missing")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "binaries:", err)
		return 2
	}
	unlock, err := env.Lock()
	if err != nil {
		fmt.Fprintln(os.Stderr, "binaries:", err)
		return 1
	}
	defer unlock()
	bins, err := buildSources(context.Background(), findLabRoot(mustGetwd()), *out, sources)
	if err != nil {
		fmt.Fprintln(os.Stderr, "binaries:", err)
		return 1
	}
	fmt.Println("-bins " + strings.Join(bins, ","))
	return 0
}

func parseSources(args []string) ([]source, error) {
	if len(args) == 0 {
		return nil, errors.New("want name=contestant:revision")
	}
	seen := map[string]bool{}
	var out []source
	for _, arg := range args {
		name, rest, _ := strings.Cut(arg, "=")
		contestant, revision, _ := strings.Cut(rest, ":")
		if !fileName.MatchString(name) || !fileName.MatchString(contestant) || revision == "" {
			return nil, fmt.Errorf("%q is not name=contestant:revision", arg)
		}
		if seen[name] || name == "SHA256" {
			return nil, fmt.Errorf("the name %q is taken", name)
		}
		seen[name] = true
		out = append(out, source{name, contestant, revision})
	}
	return out, nil
}

// buildSources gives each program a checkout of its own commit, because lock files and profiles belong to one compiler.
func buildSources(ctx context.Context, root, out string, sources []source) ([]string, error) {
	out, err := filepath.Abs(out)
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(out, ", ") {
		return nil, fmt.Errorf("-bins cannot name a path with a comma or a space: %s", out)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, err
	}
	var bins, sums []string
	for _, s := range sources {
		path := filepath.Join(out, s.name)
		c, err := buildSource(ctx, root, path, s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		sums = append(sums, fmt.Sprintf("%x  %s\n", sha256.Sum256(data), s.name))
		settings := c.Port
		if c.Toolchain != "" {
			settings += "@" + c.Toolchain
		}
		bins = append(bins, s.name+"="+settings+":"+path)
		fmt.Fprintf(os.Stderr, "binaries: %s is %s of %s, sha256 %.12s\n", s.name, settings, s.revision, sums[len(sums)-1])
	}
	return bins, os.WriteFile(filepath.Join(out, "SHA256"), []byte(strings.Join(sums, "")), 0o644)
}

func buildSource(ctx context.Context, root, path string, s source) (c env.Contestant, err error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return c, err
	}
	// The bytes of the Rust program depend on the path of its checkout, so the path stays the same.
	tree := filepath.Join(cache, "spnego-lab", "binaries", s.contestant)
	git := func(args ...string) error {
		if out, err := exec.CommandContext(ctx, "git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			return fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if err := errors.Join(os.RemoveAll(tree), git("worktree", "prune")); err != nil {
		return c, err
	}
	if err := git("worktree", "add", "--detach", tree, s.revision+"^{commit}"); err != nil {
		return c, err
	}
	defer func() { err = errors.Join(err, git("worktree", "remove", "--force", tree)) }()
	if c, err = env.LoadContestantFrom(tree, s.contestant); err != nil {
		return c, err
	}
	if err := checkToolchain(filepath.Join(root, "lab", "toolchains.json"), c, c.Dir); err != nil {
		return c, fmt.Errorf("toolchain: %w", err)
	}
	return c, c.BuildTo(ctx, "release", path)
}
