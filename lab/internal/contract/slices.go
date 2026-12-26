package contract

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Slice is one step of a port: what it builds and the P0 rules it must meet.
type Slice struct {
	Name   string   `json:"slice"`
	Builds string   `json:"builds"`
	IDs    []string `json:"ids"`
}

// LoadSlices reads lab/contract/slices.json, in build order.
func LoadSlices() ([]Slice, error) {
	dir, err := ContractDir()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "slices.json"))
	if err != nil {
		return nil, err
	}
	var slices []Slice
	if err := json.Unmarshal(data, &slices); err != nil {
		return nil, fmt.Errorf("slices.json: %w", err)
	}
	return slices, nil
}

// IDsThrough returns the P0 rules with the given gate that a port must meet
// once it has finished the named slice, which includes the earlier slices.
func (c *Catalogue) IDsThrough(name, gate string) ([]string, error) {
	slices, err := LoadSlices()
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, s := range slices {
		for _, id := range s.IDs {
			if c.ByID[id].Gate == gate {
				ids = append(ids, id)
			}
		}
		if s.Name == name {
			return ids, nil
		}
	}
	return nil, fmt.Errorf("no slice %q in slices.json", name)
}
