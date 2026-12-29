package bench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

// Workload reshapes the published scenarios. The orchestrator keeps variants
// outside the repository, so that no contestant can be tuned to them. A zero
// field leaves the scenario as published.
type Workload struct {
	Name string `json:"name"`
	// S1, S1max, S6 and S7: connections and response body bytes.
	Conns    int `json:"conns"`
	BodySize int `json:"body_size"`
	// S2: bytes echoed through each new tunnel.
	EchoSize int `json:"echo_size"`
	// S3: connections and body bytes, each way.
	BulkConns int `json:"bulk_conns"`
	BulkSize  int `json:"bulk_size"`
	// S4: tunnels and bytes per write.
	Tunnels int `json:"tunnels"`
	Chunk   int `json:"chunk"`
	// Headers are field lines added to every S1, S3, S6 and S7 request.
	Headers []string `json:"headers"`
	// Changing adds a traceparent field of 55 characters to every S1, S1max, S6
	// and S7 request. This many in a hundred carry a new value, and the others
	// one that they share. With 0 all have the same. Left out, no request has
	// the field, as published.
	Changing *int `json:"changing,omitempty"`
}

// ReadWorkload loads a variant and refuses unknown fields, which would
// otherwise measure the published scenario under another name.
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
	case load.ModeS4:
		set(&cfg.Tunnels, w.Tunnels)
		set(&cfg.Chunk, w.Chunk)
	}
	cfg.Headers = w.Headers
}
