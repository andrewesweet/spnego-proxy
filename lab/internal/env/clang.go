package env

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	clangName    = regexp.MustCompile(`^clang-([0-9]+)$`)
	clangVersion = regexp.MustCompile(`clang version ([0-9]+)`)
)

// Blood fails if $BLOOD_CC does not begin with clang, and a profile's
// format version (12 for LLVM 19, 20 and 21) cannot tell which clang took it.
func (c Contestant) CheckClang(ctx context.Context) error {
	if c.Clang == 0 {
		return nil
	}
	cc, from := c.CC, "--cc"
	if cc == "" {
		cc, from = bloodClang()
	}
	for profile, build := range c.Build {
		if c.CC != "" && !strings.Contains(build+" ", "--cc "+c.CC+" ") {
			return fmt.Errorf("contestant %s: the %s build does not use --cc %s", c.Name, profile, c.CC)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, cc, "--version").Output()
	if err != nil {
		return fmt.Errorf("contestant %s: want clang %d, but %s would take %s (%s), which does not run: %w", c.Name, c.Clang, c.Name, cc, from, err)
	}
	if m := clangVersion.FindStringSubmatch(string(out)); m == nil || m[1] != strconv.Itoa(c.Clang) {
		first, _, _ := strings.Cut(string(out), "\n")
		return fmt.Errorf("contestant %s: want clang %d, but %s would take %s (%s), which is %q", c.Name, c.Clang, c.Name, cc, from, first)
	}
	return nil
}

func bloodClang() (cc, from string) {
	if cc := os.Getenv("BLOOD_CC"); cc != "" {
		return cc, "BLOOD_CC"
	}
	return newestClang(filepath.SplitList(os.Getenv("PATH"))), "the newest on PATH"
}

type Toolchain struct {
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Clang   int               `json:"clang"`
	CC      string            `json:"cc"`
	Env     map[string]string `json:"env"`
	Run     string            `json:"run"`
	Want    string            `json:"want"`
}

// PinnedToolchain needs a version only if the file has more than one for the name.
func PinnedToolchain(file, name, version string) (pin Toolchain, ok bool, err error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return pin, false, err
	}
	var pins []Toolchain
	if err := json.Unmarshal(data, &pins); err != nil {
		return pin, false, fmt.Errorf("%s: %w", file, err)
	}
	var found []Toolchain
	var versions []string
	for _, p := range pins {
		if p.Name != name {
			continue
		}
		versions = append(versions, p.Version)
		if version == "" || p.Version == version {
			found = append(found, p)
		}
	}
	switch {
	case len(found) == 1:
		return found[0], true, nil
	case version == "" && len(found) == 0:
		return pin, false, nil
	}
	return pin, false, fmt.Errorf("%s: %s with version %q: want one of %q", file, name, version, versions)
}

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
