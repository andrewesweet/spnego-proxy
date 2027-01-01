package bench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

type Workload struct {
	Name      string   `json:"name"`
	Conns     int      `json:"conns"`
	BodySize  int      `json:"body_size"`
	EchoSize  int      `json:"echo_size"`
	BulkConns int      `json:"bulk_conns"`
	BulkSize  int      `json:"bulk_size"`
	Tunnels   int      `json:"tunnels"`
	Chunk     int      `json:"chunk"`
	Headers   []string `json:"headers"`
	Changing  *int     `json:"changing,omitempty"`
}

func ReadWorkload(path string) (Workload, error) {
	var w Workload
	data, err := os.ReadFile(path)
	if err != nil {
		return w, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return w, fmt.Errorf("workload %s: %w", path, err)
	}
	if w.Name == "" {
		return w, fmt.Errorf("workload %s: name is required", path)
	}
	for _, h := range w.Headers {
		if name, _, ok := strings.Cut(h, ":"); !ok || name == "" || strings.ContainsAny(h, "\r\n") {
			return w, fmt.Errorf("workload %s: %q is not a field line", path, h)
		}
	}
	if w.Changing != nil && (*w.Changing < 0 || *w.Changing > 100) {
		return w, fmt.Errorf("workload %s: changing is %d, want 0 to 100", path, *w.Changing)
	}
	return w, nil
}

func (w Workload) apply(cfg *load.Config) {
	set := func(dst *int, v int) {
		if v > 0 {
			*dst = v
		}
	}
	switch cfg.Mode {
	case load.ModeS1, load.ModeS6, load.ModeS7:
		set(&cfg.Conns, w.Conns)
		set(&cfg.BodySize, w.BodySize)
		cfg.Changing = w.Changing
	case load.ModeS2:
		set(&cfg.BodySize, w.EchoSize)
	case load.ModeS3:
		set(&cfg.Conns, w.BulkConns)
		set(&cfg.BodySize, w.BulkSize)
	case load.ModeFlow:
		set(&cfg.Tunnels, w.Tunnels)
	case load.ModeS4:
		set(&cfg.Tunnels, w.Tunnels)
		set(&cfg.Chunk, w.Chunk)
	}
	cfg.Headers = w.Headers
}
