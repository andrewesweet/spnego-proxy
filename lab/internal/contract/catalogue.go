package contract

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Entry is one row of lab/contract/catalogue.json.
type Entry struct {
	ID            string            `json:"id"`
	Gate          string            `json:"gate"`
	Kind          string            `json:"kind"`
	Source        string            `json:"source"`
	Level         string            `json:"level"`
	Statement     string            `json:"statement"`
	Stimulus      string            `json:"stimulus"`
	Expect        string            `json:"expect"`
	GoTests       []string          `json:"go_tests"`
	Formal        *string           `json:"formal"`
	Blackbox      bool              `json:"blackbox"`
	NeedsKDC      bool              `json:"needs_kdc"`
	Priority      string            `json:"priority"`
	GoDeviates    *string           `json:"go_deviates"`
	WhyNot        *string           `json:"why_not"`
	NotApplicable map[string]string `json:"not_applicable,omitempty"`
}

// Catalogue is the validated list of entries.
type Catalogue struct {
	Entries []Entry
	ByID    map[string]Entry
}

// RepoRoot locates the repository root by walking upward for lab/contestants.
func RepoRoot() (string, error) {
	starts := []string{}
	if v := os.Getenv("LAB_ROOT"); v != "" {
		starts = append(starts, v)
	}
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	if exe, err := os.Executable(); err == nil {
		starts = append(starts, filepath.Dir(exe))
	}
	for _, start := range starts {
		dir, err := filepath.Abs(start)
		if err != nil {
			continue
		}
		for i := 0; i < 14; i++ {
			if st, err := os.Stat(filepath.Join(dir, "lab", "contestants")); err == nil && st.IsDir() {
				return dir, nil
			}
			if st, err := os.Stat(filepath.Join(dir, "contestants")); err == nil && st.IsDir() {
				return filepath.Dir(dir), nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "", fmt.Errorf("cannot locate repository root containing lab/contestants")
}

func ContractDir() (string, error) {
	root, err := RepoRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "lab", "contract"), nil
}

// LoadCatalogue reads and indexes lab/contract/catalogue.json.
func LoadCatalogue() (*Catalogue, error) {
	dir, err := ContractDir()
	if err != nil {
		return nil, err
	}
	return LoadCatalogueFile(filepath.Join(dir, "catalogue.json"))
}

func LoadCatalogueFile(path string) (*Catalogue, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c := &Catalogue{Entries: entries, ByID: make(map[string]Entry, len(entries))}
	for _, e := range entries {
		c.ByID[e.ID] = e
	}
	return c, nil
}

// Totals holds verdict counts.
type Totals struct {
	Total      int            `json:"total"`
	ByVerdict  map[string]int `json:"by_verdict"`
	ByPriority map[string]int `json:"by_priority"`
	ByGate     map[string]int `json:"by_gate"`
	Matrix     map[string]int `json:"matrix"` // priority/gate/verdict
}

func (c *Catalogue) SelectIDs(ids []string) []Entry {
	var out []Entry
	for _, e := range c.Entries {
		if len(ids) == 0 {
			out = append(out, e)
			continue
		}
		for _, want := range ids {
			if e.ID == want {
				out = append(out, e)
				break
			}
		}
	}
	return out
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
