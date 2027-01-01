package bench

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
)

// OtherTree is the error of a lab that would build the generator and the upstream from sources other than its own.
type OtherTree struct{ Lab, Tree string }

func (e *OtherTree) Error() string {
	return fmt.Sprintf("this lab was built from %s, but the generator and the upstream would be built from %s", e.Lab, e.Tree)
}

// SameTree returns an *OtherTree unless the running lab was built from the commit at root and nothing under lab/ has changed since.
func SameTree(ctx context.Context, root string) error {
	var settings []debug.BuildSetting
	if info, ok := debug.ReadBuildInfo(); ok {
		settings = info.Settings
	}
	return sameTree(ctx, root, settings)
}

func sameTree(ctx context.Context, root string, settings []debug.BuildSetting) error {
	e := &OtherTree{Lab: "an unknown revision"}
	for _, s := range settings {
		if s.Key == "vcs.revision" {
			e.Lab = s.Value
		}
	}
	head, err := gitOutput(ctx, root, "rev-parse", "HEAD")
	if err != nil {
		e.Tree = fmt.Sprintf("an unknown revision (%v)", err)
		return e
	}
	changes, err := gitOutput(ctx, root, "status", "--porcelain", "--untracked-files=all", "--", "lab")
	switch {
	case err != nil:
		e.Tree = fmt.Sprintf("%s with unknown changes (%v)", head, err)
	case changes != "":
		e.Tree = head + " with changes under lab/"
	case head == e.Lab:
		return nil
	default:
		e.Tree = head
	}
	return e
}

func gitOutput(ctx context.Context, root string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", root}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		first, _, _ := strings.Cut(strings.TrimSpace(stderr.String()), "\n")
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.ReplaceAll(first, filepath.Clean(root), "the tree"))
	}
	return strings.TrimSpace(string(out)), nil
}
