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

// CheckClang refuses a machine on which Blood would take another clang than the one
// that the lab pins. It takes $BLOOD_CC, else the newest clang-NN on PATH, else clang.
// CheckClang does nothing for a contestant without a clang in lab/toolchains.json.
//
// With --pgo the file name in $BLOOD_CC must begin with clang. Blood 0.0.25 stops with
// an error if it does not, and 0.0.23 ignored the profile without a word.
//
// It cannot tell which clang took a profile. The file has only the version of its
// format, and that is 12 for LLVM 19, 20 and 21.
func (c Contestant) CheckClang(ctx context.Context) error {
	if c.Clang == 0 {
		return nil
	}
	cc, from := os.Getenv("BLOOD_CC"), "BLOOD_CC"
	if cc == "" {
		cc, from = newestClang(filepath.SplitList(os.Getenv("PATH"))), "the newest on PATH"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, cc, "--version").Output()
	if err != nil {
		return fmt.Errorf("contestant %s: want clang %d, but blood would take %s (%s), which does not run: %w", c.Name, c.Clang, cc, from, err)
	}
	if m := clangVersion.FindStringSubmatch(string(out)); m == nil || m[1] != strconv.Itoa(c.Clang) {
		first, _, _ := strings.Cut(string(out), "\n")
		return fmt.Errorf("contestant %s: want clang %d, but blood would take %s (%s), which is %q", c.Name, c.Clang, cc, from, first)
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
