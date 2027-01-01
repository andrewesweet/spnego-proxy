package load

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/bulk"
	"github.com/andrewesweet/spnego-proxy/lab/internal/upstream"
)

func runFlowThrough(t *testing.T, mode Mode, f *fault, up, both bool, at int64) (*Result, upstream.Stats) {
	t.Helper()
	srv, err := upstream.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cfg := baseConfig(mode, startBulkRelay(t, srv.Addr, f, up, at))
	cfg.Upload, cfg.Both, cfg.Tunnels, cfg.Conns = up && !both, both, 2, 2
	if mode == ModeS1bulk {
		cfg.Beside = srv.Addr
	}
	cfg.Duration, cfg.Timeout, cfg.Rate = 100*time.Millisecond, 700*time.Millisecond, 200
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return res, srv.Stats()
}

func TestFlow(t *testing.T) {
	faults := []struct {
		fault
		at int64
	}{
		{bulkFaults[0], 3},
		{bulkFaults[1], 100_000},
		{bulkFaults[2], 100_000},
		{bulkFaults[3], 100_000},
		{bulkFaults[4], 2*bulk.FlowChunk - 5},
		{fault{"a whole chunk lost", bulk.FlowChunk, func([]byte) []byte { return nil }}, bulk.FlowChunk},
		{fault{"a whole chunk twice", bulk.FlowChunk, func(b []byte) []byte { return append(b, b...) }}, 0},
	}
	for _, dir := range []struct {
		name     string
		up, both bool
	}{{"down", false, false}, {"up", true, false}, {"both", true, true}} {
		t.Run(dir.name, func(t *testing.T) {
			t.Parallel()
			res, st := runFlowThrough(t, ModeFlow, nil, dir.up, dir.both, 0)
			if res.Success != 2 || res.Errors.Total() != 0 || res.Unfinished != 0 || len(st.Violations) != 0 ||
				(res.BytesSent > 0) != dir.up || (res.BytesReceived > 0) != (!dir.up || dir.both) ||
				st.BytesIn != res.BytesSent || st.BytesOut != res.BytesReceived {
				t.Errorf("%+v, upstream %+v", res, st)
			}
		})
		for _, f := range faults {
			t.Run(fmt.Sprintf("%s/%s", dir.name, f.name), func(t *testing.T) {
				t.Parallel()
				res, st := runFlowThrough(t, ModeFlow, &f.fault, dir.up, dir.both, f.at)
				if res.Success > 1 || res.Errors.Total() == 0 {
					t.Errorf("nothing noticed: success=%d errors=%+v violations=%v", res.Success, res.Errors, st.Violations)
				}
			})
		}
	}
}

func TestBothDirectionsOfBodies(t *testing.T) {
	res, st := runFlowThrough(t, ModeS3, nil, true, true, 0)
	if res.Errors.Total() != 0 || res.BytesSent == 0 || res.BytesReceived == 0 || len(st.Violations) != 0 {
		t.Errorf("sent=%d received=%d errors=%+v violations=%v", res.BytesSent, res.BytesReceived, res.Errors, st.Violations)
	}
}

func TestSmallRequestsBesideFlows(t *testing.T) {
	res, st := runFlowThrough(t, ModeS1bulk, nil, false, false, 0)
	if res.Success != 30 || res.Latency.Count != 20 || res.Beside.Count != 10 || res.Errors.Total() != 0 || res.BulkTunnels != 2 || res.BulkErrors.Total() != 0 || res.BytesReceived == 0 {
		t.Errorf("%+v, upstream %+v", res, st)
	}
	own := 0
	for _, token := range st.TokenSample {
		if OwnToken(token) {
			own++
		}
	}
	if own != 1 || len(st.TokenSample) != 5 {
		t.Errorf("%d of %d tokens count as the lab's, want 1 of 5", own, len(st.TokenSample))
	}
	lost, _ := runFlowThrough(t, ModeS1bulk, &bulkFaults[1], false, false, 100_000)
	if lost.BulkTunnels != 1 || lost.BulkErrors.Total() == 0 || lost.Errors.Total() != 0 {
		t.Errorf("a lost byte beside the requests went unnoticed: %+v", lost)
	}
}
