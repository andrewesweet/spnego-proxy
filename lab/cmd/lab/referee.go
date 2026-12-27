package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/contract"
	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func init() {
	register("referee", runReferee)
	isolated["referee"] = true
}

// runReferee judges the contract cases by the reference proxy. Exit codes: 0
// every verdict is right, 1 one is wrong, 2 the tool failed, 4 nothing is wrong
// but something was not measured.
func runReferee(args []string) int {
	fs := flag.NewFlagSet("referee", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	bin := fs.String("bin", "", "an already built reference proxy, instead of building lab/cmd/traceref")
	jobs := fs.Int("jobs", 40, "cases at the same time; most of their time is waiting")
	jsonPath := fs.String("json", "", "write every verdict as JSON to this file")
	verbose := fs.Bool("v", false, "print the right verdicts too")
	var only, cases stringList
	fs.Var(&only, "only", "only these faults and variants; repeatable, a list, or with a star")
	fs.Var(&cases, "case", "only these cases; repeatable, a list, or with a star")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "referee:", err)
		return 2
	}
	table, err := contract.LoadRefereeTable()
	if err != nil {
		return fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	if *bin == "" {
		root := findLabRoot(mustGetwd())
		if root == "" {
			return fail(errors.New("cannot locate the repository root"))
		}
		dir, err := os.MkdirTemp("", "lab-referee-bin-")
		if err != nil {
			return fail(err)
		}
		defer os.RemoveAll(dir)
		*bin = filepath.Join(dir, "traceref")
		build := exec.CommandContext(ctx, "go", "build", "-o", *bin, "./cmd/traceref")
		build.Dir = filepath.Join(root, "lab")
		if out, err := build.CombinedOutput(); err != nil {
			return fail(fmt.Errorf("build traceref: %w: %s", err, out))
		}
	}
	if *bin, err = filepath.Abs(*bin); err != nil {
		return fail(err)
	}
	faults, variants, err := refereeNames(ctx, *bin)
	if err != nil {
		return fail(err)
	}
	if err := table.Check(faults, variants); err != nil {
		return fail(err)
	}
	if os.Getenv("LAB_NO_LOCK") == "" {
		unlock, err := env.Lock()
		if err != nil {
			return fail(err)
		}
		defer unlock()
	}

	start := time.Now()
	rulings, err := contract.Referee(ctx, table, contract.RefereeOptions{
		Binary: *bin, Jobs: *jobs, Only: only, Cases: cases,
		Report: func(r contract.Ruling) {
			if !r.Right() || *verbose {
				fmt.Println(refereeLine(r))
			}
		},
	})
	if err != nil {
		return fail(err)
	}
	if *jsonPath != "" {
		data, err := json.MarshalIndent(rulings, "", "  ")
		if err == nil {
			err = os.WriteFile(*jsonPath, append(data, '\n'), 0o644)
		}
		if err != nil {
			return fail(err)
		}
	}
	return refereeSummary(rulings, time.Since(start))
}

func refereeNames(ctx context.Context, bin string) (faults, variants []string, err error) {
	out, err := exec.CommandContext(ctx, bin, "-names").Output()
	if err != nil {
		return nil, nil, fmt.Errorf("traceref -names: %w", err)
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		switch f := strings.SplitN(sc.Text(), "\t", 3); f[0] {
		case "fault":
			faults = append(faults, f[1])
		case "variant":
			variants = append(variants, f[1])
		}
	}
	return faults, variants, sc.Err()
}

func refereeLine(r contract.Ruling) string {
	word := "WRONG"
	switch {
	case r.Right():
		word = "right"
	case r.Result.Verdict == contract.VerdictNotMeasured:
		word = "OPEN"
	}
	line := fmt.Sprintf("%-5s  %-28s %-40s want %s, got %s in %s", word, r.Proxy, r.Result.ID, r.Want, r.Result.Verdict, r.Result.Duration)
	if r.Result.Tries > 1 {
		line += fmt.Sprintf(", %d runs", r.Result.Tries)
	}
	if e := strings.ReplaceAll(r.Result.Error, "\n", " | "); e != "" {
		line += ": " + e[:min(len(e), 600)]
	}
	return line
}

func refereeSummary(rulings []contract.Ruling, took time.Duration) int {
	proxies := map[string]bool{}
	var pass, fault, wrong, open int
	for _, r := range rulings {
		proxies[r.Proxy] = true
		switch {
		case r.Right() && r.Want == contract.VerdictPass:
			pass++
		case r.Right():
			fault++
		case r.Result.Verdict == contract.VerdictNotMeasured:
			open++
		default:
			wrong++
		}
	}
	names := make([]string, 0, len(proxies))
	for name := range proxies {
		names = append(names, name)
	}
	slices.Sort(names)
	fmt.Printf("%d verdicts on %d proxies in %s: %d right passes, %d right failures, %d wrong, %d not measured\n",
		len(rulings), len(names), took.Round(time.Second), pass, fault, wrong, open)
	switch {
	case wrong > 0:
		return 1
	case open > 0:
		return contract.ExitNotMeasured
	}
	return 0
}
