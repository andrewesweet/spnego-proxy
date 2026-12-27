package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bench"
)

func init() { register("report", runReport) }

// runReport prints one report for several sessions of the same race.
func runReport(args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: lab report [-scenarios S1,S2] [-metrics S1/cpu_per_1k,S2/p99_ms] [PROFILE=]RESULTS_DIR...")
		fs.PrintDefaults()
	}
	scenarios := fs.String("scenarios", "", "comma-separated scenarios; all when empty")
	blocks := fs.Int("blocks", 0, "planned blocks per session, for old results without plan.json")
	pair := fs.String("pair", "", "candidate/baseline for an optimisation round (default new/old)")
	var metrics []string
	fs.Func("metrics", "planned headline metrics for one Holm correction, e.g. S1/p99_ms or lan/S1/p99_ms", func(list string) error {
		for _, metric := range strings.Split(list, ",") {
			if strings.TrimSpace(metric) == "" {
				return errors.New("empty metric name")
			}
			metrics = append(metrics, strings.TrimSpace(metric))
		}
		return nil
	})
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return 2
	}
	cfg := bench.ReportOptions{Scenarios: splitList(*scenarios), Metrics: metrics, Blocks: *blocks}
	if *pair != "" {
		pairs, err := parsePairs(*pair)
		if len(metrics) == 0 || err != nil || len(pairs) != 1 {
			fmt.Fprintln(os.Stderr, "report: use -pair candidate/baseline with -metrics")
			return 2
		}
		cfg.Pair = pairs[0]
	}
	text, err := bench.Report(fs.Args(), cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		return 1
	}
	fmt.Print(text)
	return 0
}
