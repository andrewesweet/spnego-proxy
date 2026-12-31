package main

import (
	"context"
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
	report("toolchain", start, errors.Join(checkToolchain(filepath.Join(root, "lab", "toolchains.json"), c, dir),
		c.CheckClang(context.Background())))
	for _, s := range c.Check {
		start := time.Now()
		_, err := runStep(dir, s.Run, c.Environ(), *timeout)
		report(s.Name, start, err)
	}
	if failed > 0 {
		return 1
	}
	return 0
}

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

func checkToolchain(file string, c env.Contestant, dir string) error {
	pin, ok, err := env.PinnedToolchain(file, c.Port, c.Toolchain)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("no pinned toolchain for %s", c.Name)
	}
	out, err := runStep(dir, pin.Run, c.Environ(), time.Minute)
	if err != nil {
		return err
	}
	if !strings.Contains(out, pin.Want) {
		return fmt.Errorf("want %q, have %q", pin.Want, strings.TrimSpace(out))
	}
	return nil
}

func runStep(dir, script string, environ []string, limit time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", script)
	cmd.Dir, cmd.Env = dir, environ
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%w\n%s", err, tail(string(out), 40))
	}
	return string(out), nil
}
