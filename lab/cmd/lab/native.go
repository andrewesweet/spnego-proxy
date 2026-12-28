package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/contract"
	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func init() {
	register("native", runNative)
}

// runNative runs a contestant's own tests for the rules that cannot be seen on
// the wire. It exits 3 when a P0 rule has no check, and 1 when one fails.
func runNative(args []string) int {
	fs := flag.NewFlagSet("native", flag.ContinueOnError)
	name := fs.String("c", "", "contestant name from lab/contestants/<name>.json")
	slice := fs.String("slice", "", "check only the P0 rules due by this build slice (a to e)")
	jobs := fs.Int("jobs", 4, "checks to run at once")
	timeout := fs.Duration("timeout", 5*time.Minute, "limit for each check")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *name == "" || *jobs < 1 {
		fmt.Fprintln(os.Stderr, "native: need -c NAME and -jobs of at least 1")
		return 2
	}
	c, err := env.LoadContestant(*name)
	if err != nil {
		fmt.Fprintln(os.Stderr, "native:", err)
		return 2
	}
	root, err := contract.RepoRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "native:", err)
		return 2
	}
	cat, err := contract.LoadCatalogue()
	if err != nil {
		fmt.Fprintln(os.Stderr, "native:", err)
		return 2
	}
	for id := range c.Native {
		if e, ok := cat.ByID[id]; !ok || e.Gate != "native" {
			fmt.Fprintf(os.Stderr, "native: %s lists %s, which is not a native rule in the catalogue\n", *name, id)
			return 2
		}
	}

	if err := c.CheckClang(context.Background(), c.Commands()...); err != nil {
		fmt.Fprintln(os.Stderr, "native:", err)
		return 2
	}

	var rules []contract.Entry
	var due []string
	if *slice != "" {
		if due, err = cat.IDsThrough(*slice, "native"); err != nil {
			fmt.Fprintln(os.Stderr, "native:", err)
			return 2
		}
	}
	for _, e := range cat.Entries {
		if e.Gate == "native" && (*slice == "" || slices.Contains(due, e.ID)) {
			rules = append(rules, e)
		}
	}
	verdicts := make([]string, len(rules))
	details := make([]string, len(rules))
	slots := make(chan struct{}, *jobs)
	var wg sync.WaitGroup
	for i, e := range rules {
		if reason := e.NotApplicable[*name]; reason != "" {
			verdicts[i], details[i] = "NOT-APPLICABLE", reason
			continue
		}
		check, ok := c.Native[e.ID]
		if !ok {
			verdicts[i] = "NOT-COVERED"
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			defer cancel()
			verdicts[i] = "PASS"
			if err := checkNative(ctx, filepath.Join(root, c.Dir), check); err != nil {
				verdicts[i], details[i] = "FAIL", err.Error()
			}
		})
	}
	wg.Wait()

	missing, failed := 0, 0
	for i, e := range rules {
		fmt.Printf("%-11s %s %s\n", verdicts[i], e.Priority, e.ID)
		if details[i] != "" {
			fmt.Printf("  %s\n", strings.ReplaceAll(details[i], "\n", "\n  "))
		}
		if e.Priority != "P0" {
			continue
		}
		switch verdicts[i] {
		case "NOT-COVERED":
			missing++
		case "FAIL":
			failed++
		}
	}
	fmt.Printf("P0 native: %d failed, %d without a check\n", failed, missing)
	switch {
	case missing > 0:
		return 3
	case failed > 0:
		return 1
	}
	return 0
}

func checkNative(ctx context.Context, dir string, check env.NativeCheck) error {
	if check.Run == "" || len(check.Expect) == 0 {
		return errors.New("a check needs a command and the lines that prove its tests ran")
	}
	cmd := exec.CommandContext(ctx, "bash", "-c", check.Run)
	cmd.Dir = dir
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w\n%s", err, tail(string(out), 20))
	}
	for _, want := range check.Expect {
		if !strings.Contains(string(out), want) {
			return fmt.Errorf("output lacks %q: that test did not run or did not pass", want)
		}
	}
	return nil
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	lines = lines[max(0, len(lines)-n):]
	for i, l := range lines {
		if len(l) > 300 { // some test logs dump whole tickets
			lines[i] = l[:300] + "..."
		}
	}
	return strings.Join(lines, "\n")
}
