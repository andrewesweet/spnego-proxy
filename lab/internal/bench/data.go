package bench

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

const (
	dataFlows  = 16
	bulkBeside = 4
	// Each tunnel keeps one Go processor busy. With fewer the small requests would wait for the lab and not for the proxy.
	besideProcs = 16
)

func upstreamFor(cpus helperCPUs, scenario string) (key, list string) {
	_, list = cpus.split(scenario)
	if scenario == "S1bulk" {
		return list + " " + scenario, list
	}
	return list, list
}

// runData moves as much as it can for a fixed time: S3down, S3up and S3both with bodies of 1 MiB, S4down, S4up and S4both in tunnels.
func (r *runner) runData(ctx context.Context, name string, c Contestant, opts Options, mask string, block, order int) Row {
	row := r.initRow(name, block, order, c, opts.Budget, mask)
	kind, direction := name[:2], name[2:]
	cfg := load.Config{
		Mode:           load.ModeS3,
		Upload:         direction == "up",
		Both:           direction == "both",
		Duration:       opts.FixedRunDuration,
		Conns:          dataFlows,
		BodySize:       1 << 20,
		Timeout:        10 * time.Second,
		Drain:          2 * time.Second,
		Lead:           20 * time.Millisecond,
		WarmupRequests: 1,
		Seed:           1,
		SetGC:          true,
		GCPercent:      -1,
	}
	tunnels := kind == "S4"
	if tunnels {
		cfg.Mode, cfg.Tunnels = load.ModeFlow, dataFlows
	}
	r.opts.Workload.apply(&cfg)
	m, err := r.measure(ctx, c, opts.Budget, mask, measureOpts{cfg: cfg, warmup: 20, peaks: true})
	if m == nil || m.gen == nil {
		invalidate(&row, fmt.Sprintf("measure: no result: %v", err))
		return row
	}
	r.fillMeasurement(&row, m)
	if err != nil {
		invalidate(&row, "loadgen: "+err.Error())
	}
	gen := m.gen
	validateGenerator(&row, gen)
	row.Scheduled, row.Missed, row.Unfinished = gen.Scheduled, gen.Missed, gen.Unfinished
	row.UpstreamCount = m.upAfter.Requests - m.upBefore.Requests
	row.GeneratorCount = gen.Success
	if gen.Success != gen.Scheduled || gen.Success == 0 {
		invalidate(&row, fmt.Sprintf("success %d != scheduled %d", gen.Success, gen.Scheduled))
	}
	if row.UpstreamCount != gen.Success {
		invalidate(&row, fmt.Sprintf("upstream requests %d != generator success %d", row.UpstreamCount, gen.Success))
	}
	wantConnects := int64(0)
	if tunnels {
		wantConnects = gen.Scheduled
	}
	if got := m.upAfter.Connects - m.upBefore.Connects; got != wantConnects {
		invalidate(&row, fmt.Sprintf("upstream CONNECTs %d != %d", got, wantConnects))
	}
	in, out := m.upAfter.BytesIn-m.upBefore.BytesIn, m.upAfter.BytesOut-m.upBefore.BytesOut
	if !tunnels {
		out -= uploadProof * (gen.BytesSent / int64(cfg.BodySize))
	}
	if in != gen.BytesSent || out != gen.BytesReceived {
		invalidate(&row, fmt.Sprintf("upstream bytes in/out %d/%d != generator sent/received %d/%d", in, out, gen.BytesSent, gen.BytesReceived))
	}
	if row.Violations != 0 {
		invalidate(&row, fmt.Sprintf("upstream violations %d", row.Violations))
	}
	gib := func(bytes int64) float64 { return float64(bytes) / (1 << 30) }
	if moved := gib(gen.BytesSent + gen.BytesReceived); moved > 0 {
		row.Metrics["cpu_sec_per_gib"] = row.ProxyCPU / moved
		row.Metrics["gib_per_s"] = moved / gen.DurationSeconds
		if direction == "both" {
			row.Metrics["down_gib_per_s"] = gib(gen.BytesReceived) / gen.DurationSeconds
			row.Metrics["up_gib_per_s"] = gib(gen.BytesSent) / gen.DurationSeconds
		}
		if row.ProxyCPUShare < proxyIsLimit && !c.direct() {
			dropIfHelperLimited(&row, "gib_per_s")
		}
	}
	r.checkTokenOf(c, &row, m.upAfter.Tokens)
	return row
}

// uploadProof is the body of the answer to an upload.
const uploadProof = 64

func isDataRate(scenario string) bool {
	return len(scenario) > 2 && (strings.HasPrefix(scenario, "S3") || strings.HasPrefix(scenario, "S4"))
}
