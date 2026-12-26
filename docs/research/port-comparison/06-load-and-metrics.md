# 06 — Load generation and metrics

> **Superseded in part.** The loopback speeds below crossed WSL's Hyper-V adapter, which hid real
> differences. The 55k req/s generator ceiling was the adapter's: about 500k req/s is reachable without it.
> Current numbers: [plan](../../plans/port-comparison/plan.md#what-the-research-settled), from
> `spikes/relay-rematch/run.sh`.

Legend: **M** = MEASURED here (command + output in this file or `spikes/load/`);
**D** = DOCUMENTED (URL/CLI help); **I** = INFERRED from docs/source;
**P** = partial support only. Every factual cell is labelled; definitions and
scenario proposals below are marked as such.

## Answer

- **Recommended generator:** **oha 1.17.0** for HTTP forward-proxy and TLS-over-CONNECT
  scenarios (M: proxy absolute-form and HTTPS CONNECT both returned 200; fixed-rate
  `-q`, `--latency-correction`, JSON HDR histogram, error/status distributions). No
  off-the-shelf tool covers **raw CONNECT byte relays, idle tunnels and slow clients**
  with open-loop CO-corrected HDR metrics, so use a **small custom Go driver**
  (`tunnelgen`, design below) for those four scenarios; cross-check it against oha.
  Near alternative: wrk2 for pure HTTP fixed-rate HDR (M, no CONNECT).
- **Saturation (M; direct to trivial 1 KiB origin, no proxy; `spikes/load/saturation.sh`):**
  oha unthrottled **55,682 req/s** (167,232 × 200, 63 aborted at deadline), wrk closed-loop
  54,009 req/s; fixed oha held 40,000 offered (39,969 achieved, p99 3.09 ms) and poisoned
  at 60,000 (59,759 achieved but p50 34.7 ms, p99 52.7 ms) — saturation ≈ **55k req/s**
  on this guest (generator and origin loopback share CPU; limiter not split further).
- **A/A noise and minimum detectable difference (M; same binary A and B, 10 alternating
  10 s pairs per mode, fixed-rate 2,000 req/s):** unpinned p50 A 1.470 (1.35–1.52) vs B
  1.445 (1.39–1.55) ms, p99 3.865 vs 3.575 ms, CPU 0.1786 vs 0.1686 s/1k req, throughput
  1998.94 vs 1998.93 req/s. Pinned: p50 1.400 vs 1.455 ms, p99 2.58 vs 2.60 ms, CPU
  0.1251 vs 0.1245 s/1k. Smallest honest claim: p50 ≈ 0.1 ms, p99 ≈ 1.0 ms unpinned /
  0.5 ms pinned, CPU ≈ 0.02 / 0.01 s per 1k req; pinning cut CPU/1k by ~30% and p99 by
  ~33% (full-separated ranges), despite the hypervisor hiding P/E cores.
- **Build/runtime metrics:** defined below; cgroup v2 `cpu.stat`/`memory.peak`,
  `/proc/PID/smaps_rollup`, `/proc/PID/status|stat|io|fd`, `bpftrace` (with sudo) and
  `perf trace` (with sudo, child/system-wide) all work under this WSL2 guest (M).

## 1. Per-tool matrix and commands

Target: Go `spnego-proxy` built with
`CGO_ENABLED=0 go build -o /tmp/opencode-load/spnego-proxy .`, run with
`-noproxy '*'` (no KDC: the direct route only, so SPNEGO and the upstream hop are
**not** exercised) and dummy gokrb5 flags `-user u -realm TEST.LOCAL -config ... -password-file ...`
(required on Linux even for the bypass route). Origin: `spikes/load/helpers` `-mode origin -body 1024`.
All commands below were run against that proxy; M-only tests used `uptime` load >1.0
during installation/capability checks and are qualitative, not performance numbers.
User-level tools: `oha` 1.17.0 and built `wrk2` are installed at
`~/.local/bin/oha` and `~/.local/bin/wrk2`; `hey`, `vegeta`, `fortio`, `k6`,
`bombardier` are in `~/go/bin`.

| Tool (version) | Abs-form to proxy | CONNECT | Fixed-rate open loop | CO correction | HDR export | Errors by type | Connection churn |
|---|---|---|---|---|---|---|---|
| wrk 4.1.0 (system) | M yes, Lua `wrk.format("GET", "http://127.0.0.1:19000/")` | M no | M no (closed loop) | M no | M no (only mean/stdev/max; `--latency` percentiles) | M no (only socket error counters, no non-2xx breakdown) | P via `-H 'Connection: close'` (I) |
| wrk2 (built from source `giltene/wrk2`) | M yes, same Lua script | M no | M yes `-R N` | M yes (fixed-rate scheduling, corrected HDR; D README) | M yes `-L` HdrHistogram + spectrum | P: prints "Non-2xx or 3xx responses" and "Socket errors: connect, read, write, timeout" (M) | P as wrk (I) |
| h2load nghttp2 1.59.0 (system) | M no proxy mode; 100/100 5xx through proxy | M no | M no (request rate; `-r` only connection creation rate) | M no | M no (min/max/mean/sd) | M yes status classes, failed/timeout | M `-r` connection rate |
| oha 1.17.0 (release binary) | M yes `-x http://PROXY` | M yes for `https://` via CONNECT (200) | M yes `-q N` | M yes `--latency-correction` (with `-q`) | M yes: JSON `responseTimeHistogram` + `latencyPercentiles` | M yes `statusCodeDistribution` + `errorDistribution` (e.g. aborted due to deadline) | M yes `--disable-keepalive` |
| k6 v1.8.3 (go install) | M yes, `HTTP_PROXY` + non-loopback target; loopback bypassed (Go/NO_PROXY) | M yes, `HTTPS_PROXY` + non-loopback `https://` target (closed proxy failed, real returned 200) | M yes `constant-arrival-rate` executor | M no built-in correction (D open/closed model; latency starts at send) | M no native HDR; `--out json` per-point metric stream can be post-processed; summary TrendSink sorts values | M yes `http_req_failed` tags `error`, `error_code` (e.g. `1200`) and `status` | P via per-request `Connection: close` or script (I) |
| vegeta v12.13.0 (go install) | M yes `HTTP_PROXY` + non-loopback target | M yes `HTTPS_PROXY` + non-loopback `https://` target | M yes `-rate N` | D README claims avoids CO; source `hit()` timestamps at send (I: no intended-time correction if late) | M/D `-type=hdrplot` HDR plot file; JSON quantiles; binary results retain per-request latency | M yes status codes + `Error Set` | M yes `-keepalive=false` |
| fortio 1.77.0 (go install) | M only `-stdclient` + `HTTP_PROXY` non-loopback; fast client ignores `HTTP_PROXY` (200 via closed proxy) | D/I stdlib supports HTTPS proxy; not separately probed | M yes `-qps N` (default catch-up; `-exactly` disables) | M no CO latency correction | M no HDR; JSON fixed `DurationHistogram` buckets | M yes `RetCodes`, `ErrorsDurationHistogram`; error strings logged | M yes `-connection-reuse min:max` / keepalive flags |
| hey v0.1.5 (go install) | M yes `-x http://PROXY` (bare `host:port` fails URL parse) | M yes for `https://` via `-x` (closed proxy failed, real 200) | M no (closed workers; `-q` per-worker QPS limiter) | M no | M no; `-o csv` per-request rows | M yes status distribution + error distribution | M yes `-disable-keepalive` |
| Nighthawk (latest GitHub tag 0.5.0) | **Not tested** — no prebuilt asset on releases and no `bazel` | — | — | — | — | — | — |
| rewrk (crates 0.3.2 / tag 0.5.0) | **Not tested** — `cargo install rewrk` failed building `openssl-sys v0.9.90`; git install 404 | — | — | — | — | — | — |
| bombardier (newer, go install) | M no proxy flag in `--help` | M no | M `-r` | M no | M no | M no per-type | M no |

Sample commands (all M unless noted; commands through explicit `-x` use
`env -u NO_PROXY -u no_proxy` when the target is `127.0.0.1`; the shell here exports
`NO_PROXY=127.0.0.1,localhost,::1`, which silently bypasses proxies for curl, k6,
vegeta, fortio stdlib and other env-proxy clients):

```sh
# wrk absolute-form (Lua: spikes/load/scripts/wrk-absolute.lua)
wrk -t2 -c10 -d2s -s spikes/load/scripts/wrk-absolute.lua http://127.0.0.1:18080/
# wrk2 absolute-form, fixed rate, HDR
wrk2 -t2 -c10 -d2s -R 1000 -L -s spikes/load/scripts/wrk-absolute.lua http://127.0.0.1:18080/
# oha through proxy, fixed rate + CO correction, JSON
oha -z 2s -c 10 -q 1000 --latency-correction -x http://127.0.0.1:18080 http://127.0.0.1:19000/
# oha CONNECT (TLS origin on 19443)
oha -z 1s -c 2 -q 5 -x http://127.0.0.1:18080 --insecure https://127.0.0.1:19443/
# k6 proxy HTTP (non-loopback target; script k6probe2.js); HTTPS uses HTTPS_PROXY
HTTP_PROXY=http://127.0.0.1:18080 k6 run --no-usage-report /tmp/opencode-load/k6probe2.js
# vegeta proxy HTTP/HTTPS; fortio stdlib proxy
echo "GET http://192.0.2.10:19001/" | HTTP_PROXY=http://127.0.0.1:18080 vegeta attack -duration=2s -rate=500 | vegeta report -type=text
HTTP_PROXY=http://127.0.0.1:18080 fortio load -t 1s -c 1 -qps 5 -stdclient -json - http://192.0.2.10:19001/
# hey proxy
hey -c 2 -n 10 -x http://127.0.0.1:18080 http://127.0.0.1:19000/
# h2load negative result: 100/100 5xx
h2load -n100 -c10 --h1 http://127.0.0.1:18080/
# negative installs (M): rewrk cargo error; nighthawk releases have no binary asset
cargo install rewrk   # error: failed to run custom build command for `openssl-sys v0.9.90`
curl -s https://api.github.com/repos/envoyproxy/nighthawk/releases | grep tag_name   # 0.5.0, no asset
```

MEASURED negative output details: h2load printed
`requests: 100 total, 100 started, 100 done, 0 succeeded, 100 failed, ... 100 5xx`
for both `--h1 http://127.0.0.1:18080/` and a path-embedded URL; rewrk failed
`cargo install rewrk` at `openssl-sys v0.9.90` (`rewrk v0.3.2`), and git install
returned HTTP 404 (tag 0.5.0 has no Linux asset); Nighthawk release API listed tags
0.5.0/0.4.0 with no `browser_download_url`, and `which bazel` was empty (M).

## 2. Custom tunnel driver (`tunnelgen`, design; not built in this research spike)

Design proposal only (not a measured claim). One small Go binary, stdlib only,
fixed-rate open-loop schedule: a ticker/pace loop
records `intended := start + i*interval`, each request/tunnel runs in its own
worker, and completed latency is `now - intended` (corrects CO); keep a ring of
in-flight starts so skipped/overdue slots are counted. Modes: (a) absolute-form
`GET http://origin/...` over `net.Dial` + HTTP/1.1 keep-alive (validate against oha/
wrk2 on the same host); (b) raw `CONNECT host:port` then N-byte bidirectional echo
through `spikes/load/helpers -mode echo|sink`; (c) idle tunnel (hold CONNECT, optional
1 B/min); (d) slow client (rate-limited reads/writes per conn); (e) churn (new TCP per
request/tunnel); (f) overload ramp. Per-request/tunnel error classes: connect, proxy
status non-2xx, timeout, TLS, short body, reset. Export HdrHistogram (or lossless
log-bucket histogram) per operation and summary JSON with throughput, p50/p99/p999,
errors by class, connection setup latency and tunnel first-byte latency. Keep payload
sizes and body bytes verified (origin checksum/counter) so errored/truncated requests
are not counted as success.

## 3. Metric definitions (unit; source / exact command; proof)

Rows in this table are **definitions** (a measurement specification, not an
empirical claim); measured source proofs are labelled **M** in the proof block below.

| Metric | Definition and unit | Source / command |
|---|---|---|
| Throughput | Successful completed responses ÷ measured wall time (exclude warm-up/teardown); req/s (and MiB/s payload). Cross-check with origin request counter. | Generator report (`Requests/sec`); origin counter; proxy `/proc/PID/io`. |
| Latency percentiles | p50/p99/p99.9 of per-request latency from **intended** schedule start to full response body read, successful requests only (errors separate); ms. | HDR: wrk2 `-L`, oha JSON histogram, or custom HDR. |
| CPU s / 1k requests | Proxy CPU seconds (user+system) ÷ successful requests × 1000; s CPU/1k req. | `/sys/fs/cgroup` scope `cpu.stat` `usage_usec` delta ÷ 1e6 (preferred, µs); `/proc/PID/stat` fields 14+15 ÷ `CLK_TCK` (100) fallback. M: see proof. |
| CPU s / GiB relayed | Proxy CPU seconds ÷ end-to-end payload bytes relayed (both directions, body only), GiB = 2^30; s CPU/GiB. | cgroup `cpu.stat` delta; generator byte counters cross-checked with `/proc/PID/io` `rchar/wchar` (wire bytes, diagnostic). |
| Peak RSS / PSS | Peak resident set and proportional set: KiB/MiB. Peak RSS = kernel `VmHWM` (exec to read); peak PSS = max of sampled `/proc/PID/smaps_rollup` `Pss` (sample 10 Hz) or cgroup `memory.peak` for whole process tree. Steady RSS/PSS = median of samples after warm-up (e.g. 1 Hz over last 20 s). | `/proc/PID/status` `VmHWM`, `/proc/PID/smaps_rollup` `Rss`/`Pss`, scope `/sys/fs/cgroup/.../memory.peak`. M: proof below. |
| Context switches | Voluntary + involuntary switches ÷ requests (or per second); count/1k req. Delta of `/proc/PID/status` `voluntary_ctxt_switches` + `nonvoluntary_ctxt_switches`. | `/proc/PID/status`; optional `perf stat -e context-switches` on a child (M works; attach `-p` gives `<not counted>` under WSL2). |
| Syscalls / request | Total syscalls (all threads) during window ÷ completed requests; syscalls/req (also breakdown by syscall). Diagnostic only (tracing overhead). | `sudo strace -c -f -p PID` (M works with sudo; unprivileged attach blocked by `ptrace_scope=1`), or `sudo bpftrace` tracepoint counts (M). |
| Bytes allocated | Allocator bytes per request or per GiB; bytes/req. Only from instrumented build: Go `runtime/metrics` `/gc/heap/allocs:bytes` (or pprof `alloc_space`), Rust `#[global_allocator]` counting/DHAT/jemalloc stats, Blood runtime allocator counters; not available in the stock Go CLI binary (I). `GODEBUG=gctrace=1` gives GC cycles/heap goals only, not total allocation. | Instrumented build / pprof; report N/A (unavailable) on stock CLI and do not mix with runtime CPU numbers. |
| File descriptors | Open fds at steady state (peak during churn sampled); count. | `ls /proc/PID/fd | wc -l` (M: 7 idle). |
| Threads | OS threads at steady state/peak; count. | `/proc/PID/status` `Threads` (M: 8–11 with connections; Go GOMAXPROCS + runtime). |
| Start-up → first accepted connection | Launch → first TCP connect + first HTTP 200, wall clock; ms (also log/listening only). Report median/range of ≥10 launches. | Harness: spawn process, poll `connect()` every 0.5 ms, then first request; `strace -tt -e accept4` / bpftrace accept4 timestamp for accept-side confirmation. M (10 launches, loadavg 2.06): listen 52.19 ms median (51.49–98.17), first curl 7.77 ms (6.74–9.56) extra. |
| Time to drain | SIGTERM → process exit (`waitpid`), with defined active set (idle keep-alive vs N in-flight vs active tunnels); ms. | Python harness monotonic clock; proxy logs `all connections drained`. M: no conn 1.7 ms; idle keep-alive 2.3 ms; active CONNECT with `-drain-timeout 2s` 2002 ms. |
| Connection setup latency | Generator `connect()` entry → TCP established; median/p99 ms. For churn, also first-request latency on a fresh connection. | Custom driver timestamps (`tunnelgen` churn mode); oha details text gives DNS+dialup min/avg/max (M). |
| Tunnel first-byte latency | `CONNECT` request start → first echoed payload byte after `200 Connection Established` (record CONNECT setup separately); p50/p99 ms. | Custom driver with echo target (`helpers -mode echo`); kernel timestamps via bpftrace tracepoints if needed. |

M proofs:

```text
# cgroup v2 (per-process scope; scope exists only while process runs, read before exit)
systemd-run --user --scope --unit=loadtest-metrics4 -p MemoryAccounting=yes -- \
  /tmp/opencode-load/spnego-proxy -addr 127.0.0.1:18092 ... -noproxy '*'
D=/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/loadtest-metrics4.scope
head -1 $D/cpu.stat; cat $D/memory.peak
before: usage_usec 18938   peak=2572288 bytes
after 200 proxied curls: usage_usec 505664   peak=7516160 bytes   (M)
# /proc/PID/smaps_rollup + status: Rss 11016 kB, Pss 7711 kB, VmHWM 10880 kB, Threads 11, fds 7 (M)
# /proc/PID/io: rchar 292350, wchar 260978, syscr 1340, syscw 3801 (M)
# bpftrace (needs sudo/passwordless here): tracepoint syscalls:sys_enter_{accept4,read,write}
#   gave accept4 66, read 17609, write 5865 during 20 curls (M)
# perf trace: sudo /usr/lib/linux-tools/6.8.0-163-generic/perf trace -o tr.out -- curl -s http://127.0.0.1:19000/ -o /dev/null
#   wrote 524 lines; `perf trace -a -- sleep 1` also works; `-p PID` attach produced no events in our probe,
#   and `perf stat -p PID` prints <not counted> under WSL2 (use child wrapper or system-wide) (M).
# strace: sudo strace -c -p PID works; direct attach is EPERM (ptrace_scope=1) (M).
```

Build metrics (same for Go/Rust/Blood; release flags equal and recorded):

- **Clean build**: wall time with empty compiler/build cache and warm package registry
  (Go `GOCACHE=$(mktemp -d) CGO_ENABLED=0 /usr/bin/time -f '%e' go build -o /tmp/x .`;
  Rust empty `target/`; Blood empty build dir); seconds, median of ≥5.
- **No-op build**: same command immediately again with warm cache, no source change; seconds.
- **One-line change**: scratch copy, append one comment line to main source, incremental build; seconds.
- **Peak build memory**: whole-tree cgroup v2 `memory.peak` under
  `systemd-run --user --scope -p MemoryAccounting=yes` (read before scope exit), MiB;
  `/usr/bin/time -v` max RSS secondary (misses sibling compiler processes).
- **Binary size**: `stat -c %s binary` bytes (also stripped, separately).
- **Dependency count**: direct + transitive runtime deps; Go `go list -m all | tail -n +2 | wc -l`
  and `go list -deps . | wc -l`; Rust `cargo tree --edges normal`; Blood manifest
  count; record how dev/test deps are excluded.

## 4. A/A noise test

Method: two separate processes of the **same Go binary** (A on 18181, B on 18182;
both `-noproxy '*'`) behind one trivial origin. Fixed-rate open-loop wrk2
(`-t4 -c16 -d10s -R 2000 -L`, Lua absolute-form), 10 alternating pairs per mode
(20 runs/side; pair order alternates AB/BA to balance drift), 2 s warm-up each side.
Before every pair the script records `uptime` and the 1-minute load average; a pair is
discarded and retried while load from other processes > 1.0 (see gate detail below).
CPU is proxy `/proc/PID/stat` utime+stime delta ÷ 100. Pinned mode uses
`taskset -c 0-1` proxy, `2-3` origin, `6-11` wrk2; unpinned mode uses no taskset.
Raw CSV: `spikes/load/results/aa.csv`; rerun with `spikes/load/run.sh` (and
`spikes/load/saturation.sh` for the direct saturation probe).

Gate detail (M): `run.sh` records `uptime` before every pair and appends it to the CSV.
Unpinned pairs (and pinned pair 0) ran under the stricter gate "1-minute load average
<= 1.0" before and after the pair (pinned continuation was resumed under the literal
"other processes" gate because other agents' short bursts left 1-min loadavg > 1 after
CPU was already quiet). That gate samples `/proc/stat` busy ticks over 1 s, subtracts
our helper/proxy/wrk2 pids, and requires other-process busy cores <= 1.0 before and
after each pair; `load_before`/`load_after` in the CSV remain 1-min loadavg. 276
`DISCARD` lines in `spikes/load/results/aa-run.log`; 10 valid pairs per mode; errors = 0.

| Mode | Metric | A median (min–max) | B median (min–max) | A−B diff | Robust MDE |
|---|---|---|---|---|---|
| unpinned | throughput (req/s) | 1998.94 (1998.64–1999.03) | 1998.93 (1998.22–1999.11) | +0.01 | <0.1% (schedule-fixed) |
| unpinned | p50 (ms) | 1.470 (1.350–1.520) | 1.445 (1.390–1.550) | +0.025 | 0.065 |
| unpinned | p99 (ms) | 3.865 (2.880–4.730) | 3.575 (2.590–4.730) | +0.290 | 0.97 |
| unpinned | CPU s / 1k req | 0.1786 (0.1551–0.1901) | 0.1686 (0.1491–0.2071) | +0.010 | 0.016 |
| pinned | throughput (req/s) | 1998.90 (1949.17–1999.08) | 1998.94 (1998.77–1999.20) | −0.04 | <0.1% (one 2.5% stall) |
| pinned | p50 (ms) | 1.400 (1.340–1.520) | 1.455 (1.360–1.530) | −0.055 | 0.073 |
| pinned | p99 (ms) | 2.580 (2.450–210.69) | 2.600 (2.490–2.720) | −0.020 | 0.15 |
| pinned | CPU s / 1k req | 0.1251 (0.1160–0.1406) | 0.1245 (0.1140–0.1321) | +0.0005 | 0.009 |

MDE = 1.25 × pooled robust sigma (1.4826·MAD; n=10/side, α=0.05, two-sided, power
0.8); bootstrap 95% CIs on median difference all covered 0. M: pinned is faster/cheaper
than unpinned on CPU/1k (medians 0.1773 → 0.1245 s, −30%; ranges 0.149–0.207 vs
0.114–0.141 fully separate) and p99 (3.85 → 2.60 ms, −33%), p50 only −3%
(1.47 → 1.425 ms); throughput is schedule-fixed at ~1999 req/s. One pinned A run had
a p99=210.7 ms stall (and one throughput=1949) — WSL2 tail outliers are real; use the
median of ≥10 runs, never a single p99. Pinning helps here by isolating our tasks from
other agents' unpinned vCPU contention/migration, not by selecting P-cores (guest sees
only 6 SMT pairs 0-1, 2-3, …, 10-11; no P/E topology is exposed).

## 5. Statistics

- Order: warm-up both sides; alternate A/B in pairs and alternate which side runs
  first (AB, BA, …); same binary, flags, origin, data, generator; record `uptime`/load
  before each pair and discard busy batches (>1.0 other load) (D checklist).
- Count: 10 pairs (20 runs/side) for A/A; ≥10 runs/side for real comparisons, 10–30 s
  fixed-rate runs; report median, min–max and n. Use Mann–Whitney U (unpaired) or
  Wilcoxon signed-rank on paired differences; bootstrap 95% CI for median difference;
  report errors and limiter (CPU of proxy vs generator).
- Open-loop / coordinated omission: fixed-rate schedule, latency measured from
  intended start, include missed slots (D: Gil Tene, "How NOT to Measure Latency";
  wrk2 README https://github.com/giltene/wrk2; oha `--latency-correction`
  https://github.com/hatoo/oha; k6 open vs closed models
  https://grafana.com/docs/k6/latest/using-k6/scenarios/concepts/open-vs-closed/;
  HdrHistogram https://github.com/HdrHistogram/HdrHistogram). Do not report closed-loop
  p99 as capacity or CO-corrected latency; state the generator and its rate.
- Report: verdict first (faster/slower/no measurable difference/inconclusive), median
  with unit, n, range, limiter, and any rejected batches (D checklist).

## 6. Load shapes

Scenario proposals (not measured claims); durations are capped at 60 s.

| Scenario | Connections | Rate / traffic | Body sizes | Duration | Production question |
|---|---|---|---|---|---|
| S1 small keep-alive forward | 16–64 | 1k–10k req/s fixed open-loop | 1 KiB response, 0 B request | 30 s | Steady-state header validation, Via/hop-by-hop, CPU/req, latency percentiles |
| S2 connection churn | 64–512, new TCP per request | 200–2k req/s fixed (or closed loop at max-conns) | 1 KiB | 30 s | Accept/dial/close overhead, setup latency, FD/thread churn, max-conns behaviour |
| S3 large forward bodies | 8–32 | 100–1k req/s fixed; up and down | 64 KiB–1 MiB | 30–60 s | Copy/backpressure, memory per connection, CPU/GiB, throughput ceiling |
| S4 CONNECT bulk tunnels | 8–64 tunnels | capped aggregate payload (e.g. 1 GiB total) or fixed MB/s per tunnel; bidirectional | 64 KiB–1 MiB chunks, zero HTTP framing | 30–60 s | Relay throughput, CPU s/GiB, buffer copies, fairness across tunnels |
| S5 tunnel first-byte | 1–32, new tunnel rate 10–200/s | fixed rate of CONNECT+64 B echo pings | 64 B payload | 30 s | CONNECT setup + first-byte latency, tunnel setup cost |
| S6 idle tunnels | 64–512 held open | 0 traffic (and 1 B/min variant) | none | 60 s (beyond idle-timeout test separately) | Memory/fd/goroutine per idle tunnel, idle-timeout correctness |
| S7 slow clients | 32–128 | 1–10 KiB/s read per conn (1 chunk/s) | 1 KiB–1 MiB response | 30–60 s | Backpressure, buffer memory, fairness when clients read slowly |
| S8 overload past capacity | 64–512 | fixed-rate ramp 0.5× → 2× → 4× capacity | 1 KiB | 60 s per step | Rejection/error mix, latency blow-up with CO correction, max-conns shedding |
| S9 upstream failure | 16 | fixed 1k req/s, upstream closed/502 | 1 KiB | 15 s | Error-path CPU/latency, breaker behaviour, error classification |

S3/S4 measure CPU per GiB; S5 tunnel first-byte; S6 checks idle retention against
`-idle-timeout`; all runs capped at 60 s.
