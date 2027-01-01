package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bench"
	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func init() {
	register("bench", runBench)
}

func runBench(args []string) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	contestants := fs.String("c", "go", "comma-separated contestant names")
	bins := fs.String("bins", "", "race ready-made binaries: old=/path/a,new=/path/b with the settings of the one contestant in -c, or go-old=go:/path/a,rust-new=rust:/path/b")
	pairs := fs.String("pairs", "", "compare only these pairs, named in advance, e.g. go-new/go-old,go-new/rust-new")
	seed := fs.Int64("order-seed", 0, "seed of the running order and CPU masks; 0 takes the time")
	scenarios := fs.String("scenarios", "S1,S1max,S1wrk,S2,S4,S5,S8", "comma-separated scenarios")
	budget := fs.Int("budget", 1, "proxy vCPU budget (1 or 2)")
	blocks := fs.Int("blocks", 1, "paired blocks")
	quick := fs.Bool("quick", false, "short rehearsal durations")
	rateS1 := fs.Float64("rate-s1", 0, "S1 requests per second; 0 finds half the slowest capacity")
	rateS2 := fs.Float64("rate-s2", 0, "S2 tunnels per second; 0 finds half the slowest capacity")
	loadsS1 := fs.String("loads-s1", "", "light, middle and high rate of S1light, S1mid and S1high in requests per second, e.g. 16000,80000,130000")
	loadsS2 := fs.String("loads-s2", "", "light, middle and high rate of S2light, S2mid and S2high in tunnels per second, e.g. 600,3000,5000")
	direct := fs.Bool("direct", false, "add an entry without a proxy, called direct, to the scenarios of saturation and to those with a fixed rate of S1 or S2")
	rtt := fs.Duration("rtt", 0, "emulated round trip between every pair of processes, e.g. 500us for a LAN")
	workload := fs.String("workload", "", "JSON file that reshapes the scenarios (held-out variants)")
	between := fs.String("between", "", "make this file before each block and wait until somebody has removed it, so that upkeep of the machine runs between measurements")
	sigterm := fs.Bool("sigterm", false, "end each proxy with SIGTERM and wait for it, so that a profiler can write its file; otherwise it is killed")
	otherTree := fs.Bool("other-tree", false, "for development: run although the generator and the upstream come from another revision than this lab, or from a tree with changes under lab/; every row then says so")
	out := fs.String("out", "", "results directory (default lab/results/<time>)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "bench: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *budget != 1 && *budget != 2 {
		fmt.Fprintln(os.Stderr, "bench: -budget must be 1 or 2")
		return 2
	}
	if *blocks < 1 {
		fmt.Fprintln(os.Stderr, "bench: -blocks must be >= 1")
		return 2
	}
	names := splitList(*contestants)
	if len(names) == 0 {
		fmt.Fprintln(os.Stderr, "bench: -c needs at least one contestant")
		return 2
	}
	variants, err := parseBins(*bins)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		return 2
	}
	for i := range variants {
		if variants[i].Settings == "" {
			if len(names) != 1 {
				fmt.Fprintf(os.Stderr, "bench: -bins: %s needs name=contestant:path, or exactly one contestant in -c\n", variants[i].Name)
				return 2
			}
			variants[i].Settings = names[0]
		}
	}
	contrasts, err := parsePairs(*pairs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		return 2
	}
	scens := splitList(*scenarios)
	for i, sc := range scens {
		if slices.Contains(scens[:i], sc) {
			fmt.Fprintf(os.Stderr, "bench: duplicate scenario %q\n", sc)
			return 2
		}
		if _, ok := map[string]bool{"S1bulk": true, "S3down": true, "S3up": true, "S3both": true, "S4down": true, "S4up": true, "S4both": true, "S1light": true, "S1mid": true, "S1high": true, "S2light": true, "S2mid": true, "S2high": true, "S2max": true,
			"S1": true, "S1max": true, "S1wrk": true, "S2": true, "S3": true, "S4": true, "S5": true, "S5burst": true, "S6": true, "S7": true, "S8": true}[sc]; !ok {
			fmt.Fprintf(os.Stderr, "bench: unknown scenario %q\n", sc)
			return 2
		}
	}

	var shape bench.Workload
	if *workload != "" {
		var err error
		if shape, err = bench.ReadWorkload(*workload); err != nil {
			fmt.Fprintln(os.Stderr, "bench:", err)
			return 2
		}
		if slices.Contains(scens, "S1wrk") {
			fmt.Fprintln(os.Stderr, "bench: S1wrk has a fixed request and takes no -workload")
			return 2
		}
	}

	loads := map[string][]float64{}
	for name, list := range map[string]string{"S1": *loadsS1, "S2": *loadsS2} {
		for _, item := range splitList(list) {
			rate, err := strconv.ParseFloat(item, 64)
			if err != nil {
				fmt.Fprintf(os.Stderr, "bench: -loads-s%s: %q is not a rate\n", name[1:], item)
				return 2
			}
			loads[name] = append(loads[name], rate)
		}
	}
	opts := bench.Options{
		Loads:      loads,
		OrderSeed:  *seed,
		Pairs:      contrasts,
		Scenarios:  scens,
		Budget:     *budget,
		Blocks:     *blocks,
		Between:    *between,
		Terminate:  *sigterm,
		Unlocked:   os.Getenv("LAB_NO_LOCK") != "",
		WorkDir:    *out,
		Quick:      *quick,
		RTT:        *rtt,
		Workload:   shape,
		FixedRates: map[string]float64{"S1": *rateS1, "S2": *rateS2},
		Progress: func(msg string) {
			fmt.Fprintf(os.Stderr, "[%s] %s\n", time.Now().Format("15:04:05"), msg)
		},
	}
	ctx := context.Background()
	root, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		return 1
	}
	root = findLabRoot(root)
	if root == "" {
		fmt.Fprintln(os.Stderr, "bench: cannot locate repository root")
		return 1
	}
	if _, err := helperTree(ctx, root, *otherTree); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		return 1
	}
	if err := bench.Check(opts); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		return 2
	}
	if !opts.Unlocked {
		unlock, err := env.Lock()
		if err != nil {
			fmt.Fprintln(os.Stderr, "bench:", err)
			return 1
		}
		defer unlock()
	}

	if err := limitSocketBuffers(); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		return 1
	}
	if *rtt > 0 {
		if err := addDelay(*rtt); err != nil {
			fmt.Fprintln(os.Stderr, "bench:", err)
			return 1
		}
	}

	binDir, err := os.MkdirTemp("", "opencode-lab-contestants-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		return 1
	}
	defer os.RemoveAll(binDir)
	// The tree may have moved on while this run waited for the lock.
	if opts.HelperTree, err = helperTree(ctx, root, *otherTree); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		return 1
	}
	if opts.LoadgenBin, opts.UpstreamdBin, err = bench.BuildHelpers(ctx, root, filepath.Join(binDir, "helpers")); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		return 1
	}
	entries := make([]bench.Contestant, 0, len(names)+len(variants))
	for _, v := range variants {
		c, err := env.LoadContestant(v.Settings)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bench:", err)
			return 1
		}
		v.Env = c.Env
		entries = append(entries, v)
	}
	if len(variants) > 0 {
		names = nil
	}
	for _, name := range names {
		c, err := env.LoadContestant(name)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bench:", err)
			return 1
		}
		outBin := filepath.Join(binDir, name)
		fmt.Fprintf(os.Stderr, "bench: building %s (release)\n", name)
		if err := c.BuildTo(ctx, "release", outBin); err != nil {
			fmt.Fprintln(os.Stderr, "bench:", err)
			return 1
		}
		entries = append(entries, bench.Contestant{Name: c.Name, Settings: name, Bin: outBin, Env: c.Env})
	}
	if *direct {
		entries = append(entries, bench.Direct())
	}
	for _, p := range contrasts {
		for _, name := range p {
			if !slices.ContainsFunc(entries, func(c bench.Contestant) bool { return c.Name == name }) {
				fmt.Fprintf(os.Stderr, "bench: -pairs: nobody is called %q\n", name)
				return 2
			}
		}
	}
	opts.Contestants, opts.Root = entries, root
	sum, err := bench.Run(ctx, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		return 1
	}
	fmt.Printf("report: %s\n", sum.Report)
	fmt.Printf("rows: %s (%d rows, %d invalid)\n", sum.RowsPath, len(sum.Rows), sum.Invalid)
	if sum.Invalid > 0 {
		fmt.Fprintln(os.Stderr, "bench: one or more rows were INVALID; see the report")
		return 1
	}
	return 0
}

// helperTree names the tree of the generator and the upstream if it is not the one of this lab and that is allowed.
func helperTree(ctx context.Context, root string, allowed bool) (string, error) {
	err := bench.SameTree(ctx, root)
	var other *bench.OtherTree
	if allowed && errors.As(err, &other) {
		return other.Tree, nil
	}
	if err != nil {
		return "", fmt.Errorf("%w; build the lab from this tree (go run needs -buildvcs=true), or give -other-tree for development", err)
	}
	return "", nil
}

func parsePairs(list string) ([][2]string, error) {
	var out [][2]string
	for _, item := range splitList(list) {
		a, b, ok := strings.Cut(item, "/")
		if !ok || a == "" || b == "" || a == b {
			return nil, fmt.Errorf("-pairs: %q is not one/other", item)
		}
		out = append(out, [2]string{a, b})
	}
	return out, nil
}

func parseBins(list string) ([]bench.Contestant, error) {
	var out []bench.Contestant
	for _, item := range splitList(list) {
		name, path, ok := strings.Cut(item, "=")
		if !ok || name == "" || path == "" {
			return nil, fmt.Errorf("-bins: %q is not name=path", item)
		}
		if name == bench.DirectName {
			return nil, fmt.Errorf("-bins: %q is the name of the entry without a proxy, see -direct", name)
		}
		settings := ""
		if who, rest, ok := strings.Cut(path, ":"); ok && !strings.Contains(who, "/") {
			settings, path = who, rest
		}
		if slices.ContainsFunc(out, func(c bench.Contestant) bool { return c.Name == name }) {
			return nil, fmt.Errorf("-bins: the name %q appears twice", name)
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		if st, err := os.Stat(abs); err != nil {
			return nil, fmt.Errorf("-bins: %w", err)
		} else if st.IsDir() || st.Mode()&0o111 == 0 {
			return nil, fmt.Errorf("-bins: %s is not an executable file", abs)
		}
		out = append(out, bench.Contestant{Name: name, Settings: settings, Bin: abs})
	}
	return out, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func findLabRoot(start string) string {
	dir, err := filepath.Abs(start)
	if err != nil {
		return ""
	}
	for i := 0; i < 12; i++ {
		if st, err := os.Stat(filepath.Join(dir, "lab", "contestants")); err == nil && st.IsDir() {
			return dir
		}
		if st, err := os.Stat(filepath.Join(dir, "contestants")); err == nil && st.IsDir() && filepath.Base(dir) == "lab" {
			return filepath.Dir(dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}
