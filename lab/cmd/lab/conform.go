// Command lab is the experiment runner for the spnego-proxy port comparison.
//
// This file implements the "conform" subcommand, which is the black-box
// conformance judge shared by the Go, Rust and Blood contestants.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/contract"
	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

func init() {
	register("conform", runConform)
}

func runConform(args []string) int {
	fs := flag.NewFlagSet("conform", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	contestant := fs.String("c", "", "contestant name from lab/contestants/<name>.json")
	binPath := fs.String("bin", "", "use an already built binary instead of building the contestant")
	jsonPath := fs.String("json", "", "write the full report as JSON to this file")
	jobs := fs.Int("jobs", 8, "number of parallel declarative cases")
	profile := fs.String("profile", "dev", "contestant build profile (default dev)")
	workers := fs.Int("workers", 0, "worker threads of the proxy (default 2); with -bin it also needs -c, whose settings it takes")
	slice := fs.String("slice", "", "check only the P0 rules due by this build slice (a to e)")
	var ids stringList
	fs.Var(&ids, "id", "catalogue id (or case id) to run; repeatable or comma-separated")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *contestant == "" && *binPath == "" {
		fmt.Fprintln(os.Stderr, "conform: need -c NAME or -bin PATH")
		return 2
	}
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "workers" })
	switch {
	case given && *workers < 1:
		fmt.Fprintln(os.Stderr, "conform: -workers must be at least 1")
		return 2
	case given && *contestant == "":
		fmt.Fprintln(os.Stderr, "conform: -workers with -bin needs -c NAME: each contestant has a setting of its own for the number of workers")
		return 2
	case !given:
		*workers = 2
	}
	if *slice != "" {
		cat, err := contract.LoadCatalogue()
		if err != nil {
			fmt.Fprintln(os.Stderr, "conform:", err)
			return 2
		}
		due, err := cat.IDsThrough(*slice, "wire")
		if err != nil {
			fmt.Fprintln(os.Stderr, "conform:", err)
			return 2
		}
		ids = append(ids, due...)
	}
	unlock := func() {}
	var err error
	if os.Getenv("LAB_NO_LOCK") == "" {
		unlock, err = env.Lock()
		if err != nil {
			fmt.Fprintln(os.Stderr, "conform:", err)
			return 2
		}
		defer unlock()
	}

	// The limit covers the run, not the wait for the lock.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	bin := *binPath
	var baseEnv map[string]string
	var cleanup func()
	var cand env.Contestant
	if bin == "" || given {
		if cand, err = env.LoadContestant(*contestant); err != nil {
			fmt.Fprintln(os.Stderr, "conform:", err)
			return 2
		}
		baseEnv = cand.EnvFor(env.Limits{Workers: *workers})
	}
	if bin == "" {
		dir, err := os.MkdirTemp("", "lab-conform-")
		if err != nil {
			fmt.Fprintln(os.Stderr, "conform:", err)
			return 2
		}
		cleanup = func() { _ = os.RemoveAll(dir) }
		bin = filepath.Join(dir, cand.Name)
		if err := cand.BuildTo(ctx, *profile, bin); err != nil {
			cleanup()
			fmt.Fprintln(os.Stderr, "conform:", err)
			return 2
		}
	}
	if cleanup != nil {
		defer cleanup()
	}

	report, err := contract.RunConform(ctx, contract.RunOptions{
		Contestant: *contestant,
		Binary:     bin,
		IDs:        ids,
		Jobs:       *jobs,
		BaseEnv:    baseEnv,
		Profile:    *profile,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "conform:", err)
		return 2
	}
	fmt.Print(contract.FormatReport(report))
	if *jsonPath != "" {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "conform: marshal json:", err)
			return 2
		}
		data = append(data, '\n')
		if err := os.WriteFile(*jsonPath, data, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "conform: write json:", err)
			return 2
		}
	}
	return report.ExitCode()
}
