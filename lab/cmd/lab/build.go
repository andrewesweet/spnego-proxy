package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bench"
	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func init() {
	register("build", runBuild)
}

func runBuild(args []string) int {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	contestants := fs.String("c", "go", "comma-separated contestant names")
	reps := fs.Int("n", 5, "repetitions per profile and phase")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "build: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *reps < 1 {
		fmt.Fprintln(os.Stderr, "build: -n must be >= 1")
		return 2
	}
	names := splitList(*contestants)
	if len(names) == 0 {
		fmt.Fprintln(os.Stderr, "build: -c needs at least one contestant")
		return 2
	}
	unlock, err := env.Lock()
	if err != nil {
		fmt.Fprintln(os.Stderr, "build:", err)
		return 1
	}
	defer unlock()

	root := findLabRoot(mustGetwd())
	if root == "" {
		fmt.Fprintln(os.Stderr, "build: cannot locate repository root")
		return 1
	}
	var entries []env.Contestant
	for _, name := range names {
		c, err := env.LoadContestant(name)
		if err != nil {
			fmt.Fprintln(os.Stderr, "build:", err)
			return 1
		}
		entries = append(entries, c)
	}
	rows, err := bench.Build(context.Background(), bench.BuildOptions{
		Contestants: entries,
		Reps:        *reps,
		Root:        root,
		Progress: func(msg string) {
			fmt.Fprintf(os.Stderr, "[%s] %s\n", time.Now().Format("15:04:05"), msg)
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "build:", err)
		return 1
	}
	outDir := filepath.Join(root, "lab", "results", "build-"+time.Now().UTC().Format("20060102-150405"))
	_ = os.MkdirAll(outDir, 0o755)
	rowsPath := filepath.Join(outDir, "rows.jsonl")
	if f, err := os.Create(rowsPath); err == nil {
		for _, r := range rows {
			b, _ := json.Marshal(r)
			_, _ = f.Write(append(b, '\n'))
		}
		_ = f.Close()
	}
	fmt.Printf("\n| Contestant | Profile | Phase | n | seconds median (min–max) | cgroup peak MiB | binary bytes |\n")
	fmt.Printf("|---|---|---|---:|---|---:|---:|\n")
	type key struct{ c, p, phase string }
	group := map[key][]bench.BuildRow{}
	var keys []key
	for _, r := range rows {
		k := key{r.Contestant, r.Profile, r.Phase}
		if _, ok := group[k]; !ok {
			keys = append(keys, k)
		}
		group[k] = append(group[k], r)
	}
	sort.SliceStable(keys, func(i, j int) bool {
		if keys[i].c != keys[j].c {
			return keys[i].c < keys[j].c
		}
		if keys[i].p != keys[j].p {
			return keys[i].p < keys[j].p
		}
		return keys[i].phase < keys[j].phase
	})
	for _, k := range keys {
		g := group[k]
		var secs []float64
		var peaks, bins []float64
		for _, r := range g {
			secs = append(secs, r.Seconds)
			peaks = append(peaks, float64(r.PeakMemoryBytes))
			bins = append(bins, float64(r.BinaryBytes))
		}
		sort.Float64s(secs)
		med := secs[len(secs)/2]
		if len(secs)%2 == 0 {
			med = (secs[len(secs)/2-1] + secs[len(secs)/2]) / 2
		}
		fmt.Printf("| %s | %s | %s | %d | %.3f (%.3f–%.3f) | %.1f | %.0f |\n",
			k.c, k.p, k.phase, len(g), med, secs[0], secs[len(secs)-1], medianFloat(peaks)/(1<<20), medianFloat(bins))
	}
	fmt.Printf("\nraw rows: %s\n", rowsPath)
	return 0
}

func medianFloat(v []float64) float64 {
	if len(v) == 0 {
		return math.NaN()
	}
	cp := append([]float64(nil), v...)
	sort.Float64s(cp)
	if len(cp)%2 == 1 {
		return cp[len(cp)/2]
	}
	return (cp[len(cp)/2-1] + cp[len(cp)/2]) / 2
}

func mustGetwd() string {
	wd, _ := os.Getwd()
	return wd
}
