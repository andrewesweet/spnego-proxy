package bench

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// wrkScript sends the same request as our generator, but for a fixed seed.
const wrkScript = `wrk.path = "http://any/bytes/1024?seed=1"
wrk.headers["Host"] = "any"
wrk.headers["Accept"] = "*/*"
wrk.headers["Accept-Encoding"] = "gzip, compress, deflate, br"
wrk.headers["User-Agent"] = "loadgen/1.0.0"
`

var (
	wrkRate  = regexp.MustCompile(`Requests/sec:\s+([\d.]+)`)
	wrkTotal = regexp.MustCompile(`(\d+) requests in`)
)

// runS1wrk is S1max with four client threads. Waking four costs a proxy more
// per response than waking one, which narrows the gap between fast proxies.
func (r *runner) runS1wrk(ctx context.Context, c Contestant, budget int, mask string, duration time.Duration, block, order int) Row {
	const conns = 64
	row := r.initRow("S1wrk", block, order, c, budget, mask)
	_, lim := limitsFor(budget, mask)
	proxy, err := env.StartProxy(env.WithEnv(ctx, c.Env), c.Bin, r.kdc, r.up.addr, lim)
	if err != nil {
		invalidate(&row, "start proxy: "+err.Error())
		return row
	}
	defer func() { _ = proxy.Stop() }()
	if err := warmupProxy(ctx, proxy.Addr, 20); err != nil {
		invalidate(&row, "warm-up: "+err.Error())
		return row
	}
	before, err := r.up.snapshot(ctx)
	if err != nil {
		invalidate(&row, "upstream snapshot: "+err.Error())
		return row
	}
	secs := max(1, int(duration.Round(time.Second).Seconds()))
	wctx, cancel := context.WithTimeout(ctx, time.Duration(secs+20)*time.Second)
	defer cancel()
	out, err := exec.CommandContext(wctx, "taskset", "-c", generatorCPUs(), "wrk", "-t4", "-c"+strconv.Itoa(conns),
		"-d"+strconv.Itoa(secs)+"s", "-s", r.wrkScript, "http://"+proxy.Addr).CombinedOutput()
	if err != nil {
		invalidate(&row, fmt.Sprintf("wrk: %v: %s", err, strings.TrimSpace(string(out))))
		return row
	}
	after, err := r.up.snapshot(ctx)
	if err != nil {
		invalidate(&row, "upstream snapshot: "+err.Error())
		return row
	}
	text := string(out)
	rate, total := wrkRate.FindStringSubmatch(text), wrkTotal.FindStringSubmatch(text)
	if rate == nil || total == nil || strings.Contains(text, "Non-2xx") || strings.Contains(text, "Socket errors") {
		invalidate(&row, "wrk reported errors: "+strings.TrimSpace(text))
		return row
	}
	row.GeneratorCount, _ = strconv.ParseInt(total[1], 10, 64)
	row.UpstreamCount = after.Requests - before.Requests
	// wrk stops with up to one unanswered request on each connection.
	if extra := row.UpstreamCount - row.GeneratorCount; extra < 0 || extra > conns {
		invalidate(&row, fmt.Sprintf("upstream requests %d against %d from wrk", row.UpstreamCount, row.GeneratorCount))
	}
	row.WallSeconds = float64(secs)
	row.Metrics["throughput_rps"], _ = strconv.ParseFloat(rate[1], 64)
	r.checkToken(&row, after.Tokens)
	return row
}
