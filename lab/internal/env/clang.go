package env

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	clangName    = regexp.MustCompile(`^clang-([0-9]+)$`)
	clangVersion = regexp.MustCompile(`clang version ([0-9]+)`)
)

// CheckClang refuses a machine on which the commands would not give the build that
// the lab pins. Blood takes $BLOOD_CC, else the newest clang-NN on PATH, else clang.
// With $BLOOD_CC it ignores --pgo without a word. It does nothing for a contestant
// without a clang in lab/toolchains.json.
//
// It cannot tell which clang took a profile. The file has only the version of its
// format, and that is 12 for LLVM 19, 20 and 21.
func (c Contestant) CheckClang(ctx context.Context, commands ...string) error {
	if c.Clang == 0 {
		return nil
	}
	var reasons []error
	set := os.Getenv("BLOOD_CC")
	if set != "" && slices.ContainsFunc(commands, func(s string) bool { return strings.Contains(s, "--pgo") }) {
		reasons = append(reasons, fmt.Errorf("BLOOD_CC is set to %q, and with it blood ignores the --pgo of the build line without a word; unset it", set))
	}
	cc, from := set, "BLOOD_CC"
	if cc == "" {
		cc, from = newestClang(filepath.SplitList(os.Getenv("PATH"))), "the newest on PATH"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, cc, "--version").Output()
	if err != nil {
		reasons = append(reasons, fmt.Errorf("want clang %d, but blood would take %s (%s), which does not run: %w", c.Clang, cc, from, err))
	} else if m := clangVersion.FindStringSubmatch(string(out)); m == nil || m[1] != strconv.Itoa(c.Clang) {
		first, _, _ := strings.Cut(string(out), "\n")
		reasons = append(reasons, fmt.Errorf("want clang %d, but blood would take %s (%s), which is %q", c.Clang, cc, from, first))
	}
	if err := errors.Join(reasons...); err != nil {
		return fmt.Errorf("contestant %s: the wrong C compiler: %w", c.Name, err)
	}
	return nil
}

// pinnedClang returns the "clang" entry of the named toolchain, or 0.
func pinnedClang(file, name string) (int, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return 0, err
	}
	var pins []struct {
		Name  string `json:"name"`
		Clang int    `json:"clang"`
	}
	if err := json.Unmarshal(data, &pins); err != nil {
		return 0, fmt.Errorf("%s: %w", file, err)
	}
	for _, p := range pins {
		if p.Name == name {
			return p.Clang, nil
		}
	}
	return 0, nil
}

// Commands returns every command line of the contestant.
func (c Contestant) Commands() []string {
	var all []string
	for _, s := range c.Build {
		all = append(all, s)
	}
	for _, s := range c.Check {
		all = append(all, s.Run)
	}
	for _, n := range c.Native {
		all = append(all, n.Run)
	}
	return all
}

// newestClang returns the executable clang-NN with the highest NN, or "clang".
func newestClang(dirs []string) string {
	best, name := 0, "clang"
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			m := clangName.FindStringSubmatch(e.Name())
			if m == nil {
				continue
			}
			n, err := strconv.Atoi(m[1])
			if err != nil || n <= best {
				continue
			}
			// It follows links, as Blood does.
			if st, err := os.Stat(filepath.Join(dir, e.Name())); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
				best, name = n, e.Name()
			}
		}
	}
	return name
}
