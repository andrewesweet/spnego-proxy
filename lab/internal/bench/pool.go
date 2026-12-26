package bench

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
)

// PoolReport compares the rows of several sessions of one race as one set of
// blocks. The sessions must have run the same code with the same budget and
// offered load, or their blocks are not repetitions of each other. With no
// scenarios named it reports them all.
func PoolReport(dirs, scenarios []string) (string, error) {
	var rows []Row
	opts := Options{WorkDir: "pooled"}
	rates := map[string]float64{}
	var revision string
	var versions map[string]string
	for i, dir := range dirs {
		session, err := readRows(filepath.Join(dir, "rows.jsonl"))
		if err != nil {
			return "", err
		}
		if i == 0 {
			revision, versions, opts.Budget = session[0].GitRevision, session[0].ToolVersions, session[0].Budget
		}
		next := opts.Blocks
		for _, row := range session {
			if len(scenarios) > 0 && !slices.Contains(scenarios, row.Scenario) {
				continue
			}
			if row.GitRevision != revision || row.Budget != opts.Budget {
				return "", fmt.Errorf("%s: revision %s with %d vCPU, but the first session has %s with %d", dir, row.GitRevision, row.Budget, revision, opts.Budget)
			}
			if row.Scenario != "S7" { // it offers each proxy its own capacity
				if rate, ok := rates[row.Scenario]; ok && math.Abs(rate-row.Rate) > rate/100 { // -rate-s1 takes a rounded figure
					return "", fmt.Errorf("%s: %s offered %.0f/s, but an earlier session %.0f/s", dir, row.Scenario, row.Rate, rate)
				}
				if i == 0 {
					rates[row.Scenario] = row.Rate
				}
			}
			if !slices.Contains(opts.Scenarios, row.Scenario) {
				opts.Scenarios = append(opts.Scenarios, row.Scenario)
			}
			if !slices.ContainsFunc(opts.Contestants, func(c Contestant) bool { return c.Name == row.Contestant }) {
				opts.Contestants = append(opts.Contestants, Contestant{Name: row.Contestant})
			}
			row.Block += next
			opts.Blocks = max(opts.Blocks, row.Block+1)
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return "", fmt.Errorf("no rows of %v", scenarios)
	}
	slices.SortFunc(opts.Contestants, func(a, b Contestant) int { return slices.Compare([]byte(a.Name), []byte(b.Name)) })
	cmp := compareRows(rows, opts, contestantNames(opts.Contestants))
	win := windowsReport{Note: "sampled in each session; see the rows"}
	return renderReport(opts, "", revision, versions, rates, nil, nil, rows, cmp, win), nil
}

func readRows(path string) (rows []Row, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<24)
	for sc.Scan() {
		var row Row
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			return nil, fmt.Errorf("%s: row %d: %w", path, len(rows)+1, err)
		}
		rows = append(rows, row)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s: no rows", path)
	}
	return rows, nil
}
