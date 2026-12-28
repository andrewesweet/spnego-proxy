package env

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Contestant describes one implementation in lab/contestants/<name>.json.
type Contestant struct {
	Name     string            `json:"name"`
	Dir      string            `json:"dir"` // relative to the repository root
	Build    map[string]string `json:"build"`
	Env      map[string]string `json:"env"`
	EditFile string            `json:"edit_file"`
	EditFrom string            `json:"edit_from"`
	EditTo   string            `json:"edit_to"`

	// Clang is the major version that Blood must take, from lab/toolchains.json.
	// See CheckClang.
	Clang int `json:"-"`

	// Check is the gate that every change passes: format, lint and test, in
	// the language's own tools.
	Check []Step `json:"check"`

	// Native maps a catalogue id with the native gate to the contestant's own
	// evidence for it.
	Native map[string]NativeCheck `json:"native"`
}

// Step is one named shell command. It passes when it exits 0.
type Step struct {
	Name string `json:"name"`
	Run  string `json:"run"`
}

// NativeCheck passes when Run exits 0 and prints every line in Expect. The
// lines name the tests, because a test runner whose filter matches nothing
// usually exits 0 too.
type NativeCheck struct {
	Run    string   `json:"run"`
	Expect []string `json:"expect"`
}

// LoadContestant reads lab/contestants/<name>.json.
func LoadContestant(name string) (Contestant, error) {
	var c Contestant
	root, err := repoRoot()
	if err != nil {
		return c, err
	}
	data, err := os.ReadFile(filepath.Join(root, "lab", "contestants", name+".json"))
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("contestant %s: %w", name, err)
	}
	if c.Name == "" {
		c.Name = name
	}
	if c.Dir == "" {
		c.Dir = "."
	}
	if len(c.Build) == 0 {
		return c, fmt.Errorf("contestant %s: no build profiles", name)
	}
	if c.Clang, err = pinnedClang(filepath.Join(root, "lab", "toolchains.json"), name); err != nil {
		return c, err
	}
	return c, nil
}

// BuildTo runs the named build profile in the contestant's directory with
// $OUT set to the output binary.
func (c Contestant) BuildTo(ctx context.Context, profile, out string) error {
	cmdStr, ok := c.Build[profile]
	if !ok {
		return fmt.Errorf("contestant %s: unknown build profile %q", c.Name, profile)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := c.CheckClang(ctx, cmdStr); err != nil {
		return err
	}
	root, err := repoRoot()
	if err != nil {
		return err
	}
	dir := c.Dir
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(root, dir)
	}
	outAbs, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outAbs), 0o755); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "OUT="+outAbs)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("contestant %s build %s: %w: %s", c.Name, profile, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// EnvFor returns the contestant environment with $WORKERS replaced.
func (c Contestant) EnvFor(l Limits) map[string]string {
	out := make(map[string]string, len(c.Env))
	workers := strconv.Itoa(l.Workers)
	for k, v := range c.Env {
		out[k] = strings.ReplaceAll(v, "$WORKERS", workers)
	}
	return out
}

type envCtxKey struct{}

// WithEnv attaches environment overrides for a process started with
// StartProxy. Values containing $WORKERS are expanded there with Limits.Workers.
func WithEnv(ctx context.Context, env map[string]string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, envCtxKey{}, env)
}

func envFromContext(ctx context.Context, l Limits) map[string]string {
	if ctx == nil {
		return nil
	}
	env, _ := ctx.Value(envCtxKey{}).(map[string]string)
	if len(env) == 0 {
		return nil
	}
	workers := strconv.Itoa(l.Workers)
	out := make(map[string]string, len(env))
	for k, v := range env {
		out[k] = strings.ReplaceAll(v, "$WORKERS", workers)
	}
	return out
}

func repoRoot() (string, error) {
	var starts []string
	if v := os.Getenv("LAB_ROOT"); v != "" {
		starts = append(starts, v)
	}
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	if _, file, _, ok := runtime.Caller(0); ok {
		starts = append(starts, filepath.Dir(file))
	}
	for _, start := range starts {
		dir, err := filepath.Abs(start)
		if err != nil {
			continue
		}
		for i := 0; i < 12; i++ {
			if st, err := os.Stat(filepath.Join(dir, "lab", "contestants")); err == nil && st.IsDir() {
				return dir, nil
			}
			if st, err := os.Stat(filepath.Join(dir, "contestants")); err == nil && st.IsDir() {
				if parent := filepath.Dir(dir); parent != dir {
					return parent, nil
				}
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	if len(starts) == 0 {
		return "", errors.New("cannot locate repository root")
	}
	return "", errors.New("cannot locate repository root containing lab/contestants")
}
