package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
	"github.com/andrewesweet/spnego-proxy/lab/internal/trace"
)

func init() {
	register("trace", runTrace)
	isolated["trace"] = true
}

// Exit codes of lab trace: 0 accepted, 1 a scenario was rejected, 2 the tool
// failed, 3 too much is undecided.
func runTrace(args []string) int {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var opt trace.SuiteOptions
	contestant := fs.String("c", "", "contestant name from lab/contestants/<name>.json")
	fs.StringVar(&opt.Bin, "bin", "", "use an already built binary")
	fs.StringVar(&opt.Area, "area", "tunnel", "tunnel or breaker")
	fs.Uint64Var(&opt.Seed, "seed", 1, "seed of the scenarios")
	fs.IntVar(&opt.Count, "count", 0, "number of scenarios, or of repeats of a single one (0 is the normal run of about a minute, or 3 repeats)")
	only := fs.Int("only", -1, "run only this scenario of the seed")
	fs.StringVar(&opt.Replay, "replay", "", "run the scenario in this file again, -count times (default 3)")
	fs.StringVar(&opt.Out, "out", "", "directory for the records of runs that are not accepted")
	fs.IntVar(&opt.Jobs, "jobs", 24, "scenarios at the same time")
	fs.DurationVar(&opt.LimitF, "final-drain", 5*time.Second, "F of the tunnel rules")
	links := fs.String("link", "", "only these links to the far side: direct, plain, tls13, tls12")
	known := fs.String("known", "all", "known differences to report apart, by id: all, none or a list. all leaves out short-ticket, and all,short-ticket has it too")
	noShrink := fs.Bool("no-shrink", false, "do not look for shorter scenarios")
	fs.BoolVar(&opt.Verbose, "v", false, "print the record of every run that is not accepted, and of a single run")
	proxyArgs := fs.String("proxy-args", "", "further flags for the proxy, separated by spaces")
	keep := fs.String("keep-tla", "", "keep the modules that TLC reads in this directory")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "trace:", err)
		return 2
	}
	if (*contestant == "") == (opt.Bin == "") {
		return fail(errors.New("need one of -c NAME and -bin PATH"))
	}
	opt.Only, opt.Shrink, opt.Args = *only, !*noShrink, strings.Fields(*proxyArgs)
	if *links != "" {
		opt.Links = strings.Split(*links, ",")
	}
	if err := opt.SetKnown(*known); err != nil {
		return fail(err)
	}
	root := findLabRoot(mustGetwd())
	if root == "" {
		return fail(errors.New("cannot locate the repository root"))
	}
	tlc, err := trace.NewTLC(filepath.Join(root, "lab", "spec", "model"))
	if err != nil {
		return fail(err)
	}
	tlc.Keep = *keep
	opt.TLC = tlc
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if os.Getenv("LAB_NO_LOCK") == "" {
		unlock, err := env.Lock()
		if err != nil {
			return fail(err)
		}
		defer unlock()
	}
	if *contestant != "" {
		c, err := env.LoadContestant(*contestant)
		if err != nil {
			return fail(err)
		}
		dir, err := os.MkdirTemp("", "lab-trace-bin-")
		if err != nil {
			return fail(err)
		}
		defer os.RemoveAll(dir)
		opt.Bin = filepath.Join(dir, c.Name)
		if err := c.BuildTo(ctx, "release", opt.Bin); err != nil {
			return fail(err)
		}
		opt.Env = c.EnvFor(env.Limits{Workers: 2})
	}
	report, err := trace.RunSuite(ctx, opt)
	if err != nil {
		return fail(err)
	}
	fmt.Print(report.String())
	if opt.Out != "" {
		data, err := json.MarshalIndent(report, "", " ")
		if err == nil {
			err = os.WriteFile(filepath.Join(opt.Out, "report.json"), data, 0o644)
		}
		if err != nil {
			return fail(err)
		}
	}
	return report.ExitCode()
}
