package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bench"
)

func init() { register("report", runReport) }

// runReport prints one report for several sessions of the same race.
func runReport(args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: lab report [-scenarios S1,S2] RESULTS_DIR...")
		fs.PrintDefaults()
	}
	scenarios := fs.String("scenarios", "", "comma-separated scenarios; all when empty")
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
	text, err := bench.PoolReport(fs.Args(), splitList(*scenarios))
	if err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		return 1
	}
	fmt.Print(text)
	return 0
}
