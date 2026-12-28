package bench

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// BuildOptions controls the build-time benchmark.
type BuildOptions struct {
	Contestants []env.Contestant
	Reps        int
	Root        string
	Progress    func(string)
}

// BuildRow is one timed build.
type BuildRow struct {
	Contestant      string  `json:"contestant"`
	Profile         string  `json:"profile"`
	Phase           string  `json:"phase"` // clean, noop, oneline
	Rep             int     `json:"rep"`
	Seconds         float64 `json:"seconds"`
	PeakMemoryBytes int64   `json:"peak_memory_bytes"`
	BinaryBytes     int64   `json:"binary_bytes"`
	CacheState      string  `json:"cache_state"`
	GeneratorOutput string  `json:"binary_example"` // e.g. output path suffix only
}

var buildUnitSeq atomic.Uint64

// copySources copies what git would commit, so that no build output comes along.
func copySources(ctx context.Context, src, dst string) error {
	cmd := exec.CommandContext(ctx, "git", "-C", src, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("list sources: %w", err)
	}
	for rel := range strings.SplitSeq(strings.TrimRight(string(out), "\x00"), "\x00") {
		switch top, _, _ := strings.Cut(rel, "/"); top {
		case "lab", "spikes", "ports", "docs":
			continue // beside the Go proxy, not part of it
		}
		data, err := os.ReadFile(filepath.Join(src, rel))
		if errors.Is(err, os.ErrNotExist) {
			continue // deleted but not yet committed
		}
		if err != nil {
			return err
		}
		info, err := os.Stat(filepath.Join(src, rel))
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(target, data, info.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}

func expandContestantEnv(c env.Contestant, workers int) map[string]string {
	return c.EnvFor(env.Limits{Workers: workers})
}

func runMeasuredBuild(ctx context.Context, scratchRoot, outBin string, cacheEnv map[string]string, buildCmd string, extraEnv map[string]string) (seconds float64, peakBytes, binBytes int64, err error) {
	tmpDir, err := os.MkdirTemp("", "opencode-lab-build-measure-")
	if err != nil {
		return 0, 0, 0, err
	}
	defer os.RemoveAll(tmpDir)
	timeFile := filepath.Join(tmpDir, "time.txt")
	peakFile := filepath.Join(tmpDir, "peak.txt")
	script := `cd "$LAB_BUILD_DIR" || exit 97
start=$(date +%s%N)
/bin/sh -c "$LAB_BUILD_CMD"
st=$?
end=$(date +%s%N)
printf '%s\n' $((end-start)) > "$LAB_TIME_FILE"
cg=$(awk -F:: '/::/ {print $2; exit}' /proc/self/cgroup)
if [ -n "$cg" ] && [ -r "/sys/fs/cgroup$cg/memory.peak" ]; then cat "/sys/fs/cgroup$cg/memory.peak" > "$LAB_PEAK_FILE"; fi
exit $st`
	unit := fmt.Sprintf("lab-build-%d-%d", os.Getpid(), buildUnitSeq.Add(1))
	args := []string{
		"--user", "--scope", "--quiet", "--collect", "--no-ask-password",
		"--expand-environment=no", "--unit=" + unit,
		"-p", "MemoryAccounting=yes",
		"--", "/bin/sh", "-c", script,
	}
	cmd := exec.CommandContext(ctx, "systemd-run", args...)
	cmd.Dir = scratchRoot
	envMap := map[string]string{
		"OUT":           outBin,
		"GOPROXY":       "off",
		"LAB_BUILD_DIR": scratchRoot,
		"LAB_BUILD_CMD": buildCmd,
		"LAB_TIME_FILE": timeFile,
		"LAB_PEAK_FILE": peakFile,
	}
	for k, v := range cacheEnv {
		envMap[k] = v
	}
	for k, v := range extraEnv {
		envMap[k] = v
	}
	envList := filteredEnv(os.Environ())
	for k, v := range envMap {
		envList = append(envList, k+"="+v)
	}
	cmd.Env = envList
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	runErr := cmd.Run()
	if runErr != nil {
		return 0, 0, 0, fmt.Errorf("build failed: %w: %s", runErr, strings.TrimSpace(out.String()))
	}
	if b, rerr := os.ReadFile(timeFile); rerr == nil {
		ns, perr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if perr == nil && ns > 0 {
			seconds = float64(ns) / 1e9
		}
	}
	if seconds <= 0 {
		return 0, 0, 0, fmt.Errorf("build timing missing: %s", strings.TrimSpace(out.String()))
	}
	if b, rerr := os.ReadFile(peakFile); rerr == nil {
		peakBytes, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	if st, serr := os.Stat(outBin); serr == nil {
		binBytes = st.Size()
	} else {
		return seconds, peakBytes, 0, fmt.Errorf("output binary missing: %w", serr)
	}
	return seconds, peakBytes, binBytes, nil
}

func filteredEnv(env []string) []string {
	out := env[:0:0]
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "OUT", "GOCACHE", "GOPROXY", "LAB_BUILD_DIR", "LAB_BUILD_CMD", "LAB_TIME_FILE", "LAB_PEAK_FILE",
			"RUSTC_WRAPPER", "CARGO_TARGET_DIR", "BLOOD_CACHE_DIR", "BLOOD_OBJ_CACHE", "BLOOD_PKG_CACHE", "BLOOD_DB":
			continue // a shared cache would make a clean build warm
		}
		out = append(out, kv)
	}
	return out
}

func buildCacheEnv(cacheRoot string) (map[string]string, error) {
	dirs := map[string]string{
		"GOCACHE":          filepath.Join(cacheRoot, "go"),
		"CARGO_TARGET_DIR": filepath.Join(cacheRoot, "cargo"),
		"BLOOD_CACHE_DIR":  filepath.Join(cacheRoot, "blood"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	pkgCache := os.Getenv("BLOOD_PKG_CACHE")
	if pkgCache == "" {
		if base, err := os.UserCacheDir(); err == nil {
			pkgCache = filepath.Join(base, "blood", "v1", "pkgs")
		}
	}
	dirs["BLOOD_PKG_CACHE"] = pkgCache
	return dirs, nil
}

func buildOnce(ctx context.Context, root string, c env.Contestant, profile string, rep int) ([]BuildRow, error) {
	scratchParent, err := os.MkdirTemp("", "opencode-lab-build-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratchParent)
	scratchRoot := filepath.Join(scratchParent, "src")
	outBin := filepath.Join(scratchParent, "out.bin")
	cacheEnv, err := buildCacheEnv(filepath.Join(scratchParent, "cache"))
	if err != nil {
		return nil, err
	}
	srcRoot := root
	if c.Dir != "" && c.Dir != "." {
		srcRoot = filepath.Join(root, c.Dir)
	}
	if err := copySources(ctx, srcRoot, scratchRoot); err != nil {
		return nil, fmt.Errorf("scratch copy: %w", err)
	}
	buildCmd, ok := c.Build[profile]
	if !ok {
		return nil, fmt.Errorf("contestant %s: no %s build profile", c.Name, profile)
	}
	extraEnv := expandContestantEnv(c, runtime.NumCPU())
	var rows []BuildRow
	for _, phase := range []string{"clean", "noop", "oneline"} {
		if phase == "oneline" {
			if c.EditFile == "" || c.EditFrom == "" || c.EditTo == "" {
				return nil, fmt.Errorf("contestant %s: edit_file/edit_from/edit_to are required for one-line build timing", c.Name)
			}
			if c.EditFrom == c.EditTo {
				return nil, fmt.Errorf("contestant %s: edit_from equals edit_to", c.Name)
			}
			p := filepath.Join(scratchRoot, filepath.FromSlash(c.EditFile))
			data, err := os.ReadFile(p)
			if err != nil {
				return nil, fmt.Errorf("one-line edit: %w", err)
			}
			count := strings.Count(string(data), c.EditFrom)
			if count != 1 {
				return nil, fmt.Errorf("one-line edit: edit_from occurs %d times in %s, want exactly 1", count, c.EditFile)
			}
			updated := strings.Replace(string(data), c.EditFrom, c.EditTo, 1)
			if err := os.WriteFile(p, []byte(updated), 0o644); err != nil {
				return nil, err
			}
		}
		secs, peak, binBytes, err := runMeasuredBuild(ctx, scratchRoot, outBin, cacheEnv, buildCmd, extraEnv)
		if err != nil {
			return nil, fmt.Errorf("%s %s %s rep %d: %w", c.Name, profile, phase, rep, err)
		}
		cacheState := "warm"
		if phase == "clean" {
			cacheState = "empty"
		}
		rows = append(rows, BuildRow{
			Contestant:      c.Name,
			Profile:         profile,
			Phase:           phase,
			Rep:             rep,
			Seconds:         secs,
			PeakMemoryBytes: peak,
			BinaryBytes:     binBytes,
			CacheState:      cacheState,
		})
	}
	return rows, nil
}

// Build measures build time, cgroup peak memory and binary size for every profile of each contestant on scratch copies.
func Build(ctx context.Context, opts BuildOptions) ([]BuildRow, error) {
	if opts.Reps <= 0 {
		opts.Reps = 5
	}
	root := opts.Root
	if root == "" {
		var err error
		root, err = findRoot()
		if err != nil {
			return nil, err
		}
	}
	if opts.Progress == nil {
		opts.Progress = func(string) {}
	}
	for _, c := range opts.Contestants {
		if err := c.CheckClang(ctx, c.Commands()...); err != nil {
			return nil, err
		}
	}
	var all []BuildRow
	for rep := range opts.Reps {
		for i := range opts.Contestants { // a different one goes first each time
			c := opts.Contestants[(rep+i)%len(opts.Contestants)]
			for _, profile := range sortProfiles(c.Build) {
				rows, err := buildOnce(ctx, root, c, profile, rep)
				if err != nil {
					return all, err
				}
				for _, r := range rows {
					opts.Progress(fmt.Sprintf("%s %s %s rep=%d %.3fs peak=%.1fMiB bin=%d bytes",
						r.Contestant, r.Profile, r.Phase, r.Rep, r.Seconds, float64(r.PeakMemoryBytes)/(1<<20), r.BinaryBytes))
				}
				all = append(all, rows...)
			}
		}
	}
	return all, nil
}

func sortProfiles(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		// dev before release, then alphabetical.
		if out[i] == "dev" {
			return true
		}
		if out[j] == "dev" {
			return false
		}
		return out[i] < out[j]
	})
	return out
}
