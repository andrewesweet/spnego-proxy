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

type Contestant struct {
	Name     string            `json:"name"`
	Dir      string            `json:"dir"`
	Build    map[string]string `json:"build"`
	Env      map[string]string `json:"env"`
	EditFile string            `json:"edit_file"`
	EditFrom string            `json:"edit_from"`
	EditTo   string            `json:"edit_to"`

	Port        string            `json:"-"`
	Toolchain   string            `json:"toolchain"`
	CompilerEnv map[string]string `json:"-"`
	Clang       int               `json:"-"`
	CC          string            `json:"-"`

	Check []Step `json:"check"`

	Native map[string]NativeCheck `json:"native"`
}

type Step struct {
	Name string `json:"name"`
	Run  string `json:"run"`
}

type NativeCheck struct {
	Run    string   `json:"run"`
	Expect []string `json:"expect"`
}

// LoadContestant takes the name of a file in lab/contestants. With name@version
// the contestant has another toolchain than its file says.
func LoadContestant(name string) (Contestant, error) {
	root, err := repoRoot()
	if err != nil {
		return Contestant{}, err
	}
	return loadContestant(root, root, name)
}

// LoadContestantFrom takes the contestant of another checkout. The compilers are still those that this lab pins.
func LoadContestantFrom(tree, name string) (Contestant, error) {
	root, err := repoRoot()
	if err != nil {
		return Contestant{}, err
	}
	c, err := loadContestant(tree, root, name)
	if err == nil && !filepath.IsAbs(c.Dir) {
		c.Dir = filepath.Join(tree, c.Dir)
	}
	return c, err
}

func loadContestant(tree, pins, name string) (Contestant, error) {
	var c Contestant
	port, version, chosen := strings.Cut(name, "@")
	if chosen && version == "" {
		return c, fmt.Errorf("contestant %s: no version after the @", name)
	}
	data, err := os.ReadFile(filepath.Join(tree, "lab", "contestants", port+".json"))
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("contestant %s: %w", name, err)
	}
	c.Port = port
	if c.Name == "" || chosen {
		c.Name = name
	}
	if chosen {
		c.Toolchain = version
	}
	if c.Dir == "" {
		c.Dir = "."
	}
	if len(c.Build) == 0 {
		return c, fmt.Errorf("contestant %s: no build profiles", name)
	}
	pin, _, err := PinnedToolchain(filepath.Join(pins, "lab", "toolchains.json"), port, c.Toolchain)
	if err != nil {
		return c, err
	}
	c.Clang, c.CC, c.CompilerEnv = pin.Clang, pin.CC, pin.Env
	return c, nil
}

// Environ is the environment for a command that runs the compiler of the contestant.
func (c Contestant) Environ() []string {
	out := os.Environ()
	for k, v := range c.CompilerEnv {
		out = append(out, k+"="+v)
	}
	return out
}

func (c Contestant) BuildTo(ctx context.Context, profile, out string) error {
	cmdStr, ok := c.Build[profile]
	if !ok {
		return fmt.Errorf("contestant %s: unknown build profile %q", c.Name, profile)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := c.CheckClang(ctx); err != nil {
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
	cmd.Env = append(c.Environ(), "OUT="+outAbs)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("contestant %s build %s: %w: %s", c.Name, profile, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (c Contestant) EnvFor(l Limits) map[string]string {
	out := make(map[string]string, len(c.Env))
	workers := strconv.Itoa(l.Workers)
	for k, v := range c.Env {
		out[k] = strings.ReplaceAll(v, "$WORKERS", workers)
	}
	return out
}

type envCtxKey struct{}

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
