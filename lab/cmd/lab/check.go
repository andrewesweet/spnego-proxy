package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/contract"
	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func init() {
	register("check", runCheck)
}

// toolchain pins one compiler for the whole comparison.
type toolchain struct {
	Name string `json:"name"`
	Run  string `json:"run"`
	Want string `json:"want"` // must appear in the output of Run
}

// runCheck runs the gate that every change to a contestant passes. It is the
// same command for each language, so that no thread works to a lower bar.
func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	name := fs.String("c", "", "contestant name from lab/contestants/<name>.json")
	timeout := fs.Duration("timeout", 10*time.Minute, "limit for each step")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *name == "" {
		fmt.Fprintln(os.Stderr, "check: need -c NAME")
		return 2
	}
	c, err := env.LoadContestant(*name)
	if err != nil {
		fmt.Fprintln(os.Stderr, "check:", err)
		return 2
	}
	root, err := contract.RepoRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "check:", err)
		return 2
	}
	if err := checkSteps(c.Check); err != nil {
		fmt.Fprintf(os.Stderr, "check: contestant %s: %v\n", *name, err)
		return 2
	}

	failed := 0
	report := func(step string, start time.Time, err error) {
		verdict := "PASS"
		if err != nil {
			verdict = "FAIL"
			failed++
		}
		fmt.Printf("%s %-14s %.1fs\n", verdict, step, time.Since(start).Seconds())
		if err != nil {
			fmt.Printf("  %s\n", strings.ReplaceAll(err.Error(), "\n", "\n  "))
		}
	}
	dir := filepath.Join(root, c.Dir)
	start := time.Now()
	report("toolchain", start, errors.Join(checkToolchain(filepath.Join(root, "lab", "toolchains.json"), *name, dir),
		c.CheckClang(context.Background(), c.Commands()...)))
	for _, s := range c.Check {
		start := time.Now()
		_, err := runStep(dir, s.Run, *timeout)
		report(s.Name, start, err)
	}
	if failed > 0 {
		return 1
	}
	return 0
}

// checkSteps insists on the three gates, so a contestant cannot skip one.
func checkSteps(steps []env.Step) error {
	have := map[string]bool{}
	for _, s := range steps {
		have[s.Name] = strings.TrimSpace(s.Run) != ""
	}
	for _, want := range []string{"format", "lint", "test"} {
		if !have[want] {
			return fmt.Errorf("no %q step", want)
		}
	}
	return nil
}

func checkToolchain(file, name, dir string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var pins []toolchain
	if err := json.Unmarshal(data, &pins); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	for _, p := range pins {
		if p.Name != name {
			continue
		}
		out, err := runStep(dir, p.Run, time.Minute)
		if err != nil {
			return err
		}
		if !strings.Contains(out, p.Want) {
			return fmt.Errorf("want %q, have %q", p.Want, strings.TrimSpace(out))
		}
		return nil
	}
	return fmt.Errorf("no pinned toolchain for %s", name)
}

func runStep(dir, script string, limit time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", script)
	cmd.Dir = dir
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%w\n%s", err, tail(string(out), 40))
	}
	return string(out), nil
}
