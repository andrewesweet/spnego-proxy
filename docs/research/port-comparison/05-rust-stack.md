# 05 — Rust stack for the spnego-proxy port

> **Superseded in part.** The loopback speeds below crossed WSL's Hyper-V adapter, which hid real
> differences. "No candidate clearly beats the baseline" no longer holds: `splice` cuts relay CPU by about two thirds.
> Current numbers: [plan](../../plans/port-comparison/plan.md#what-the-research-settled), from
> `spikes/relay-rematch/run.sh`.

**Answer (recommended baseline):** Rust 1.100.1, **tokio 1.55.0 multi-thread** runtime
(`rt-multi-thread`, `net`, `io-util`, `macros`; one task per connection, 16 KiB userspace
copy loops), **httparse 1.10.1 + our own strict HTTP/1.1 framing/parser and rejection table**
(no hyper), default glibc allocator and default release profile. External crates: 12
(tokio 11 + httparse 1), cargo audit/deny clean. Use **splice, io_uring (compio), allocator
swaps, LTO/PGO and hand-written parsing as measured experiments**, not baseline: none beats
the baseline clearly on loopback, and several hurt RSS, thread count or dependencies.

All MEASURED results below are reproducible with `spikes/rust-net/run.sh`; raw outputs are in
`spikes/rust-net/results/`. Unless stated, each relay uses 16 KiB copy buffers, 12 worker
threads/rings (`RELAY_THREADS=12`; tokio multi-thread uses its default of 12), 8 concurrent
echo connections × 32 MiB per run, 5 alternating runs (rotated order), and 1000 idle
connections to a holding sink. Host: Ubuntu 24.04 WSL2, kernel 6.6.87.2, 12 vCPU, 12 GB RAM.
Build commands: `cd spikes/rust-net/relay-tokio && cargo clean && cargo build [--release]`,
with the environment overrides named in each row; timings are one clean build unless noted.
Cold-build times vary between full runs (baseline release was 7.29 s in an earlier clean run
and 10.98 s here); treat differences under ~2 s as noise.

## 1. HTTP layer — hyper vs httparse+own framing vs hand-written

MEASURED command (inside `spikes/rust-net/http-probe`):
`cargo build --release --bin probe-hand`; `cargo build --release --bin probe-httparse --features httparse-probe`;
`cargo build --release --bin probe-hyper --features hyper-probe`; then run each binary.

| Property | hyper 1.13.1 | httparse 1.10.1 + own framing | hand-written (`probe_hand.rs`) |
| --- | --- | --- | --- |
| Header order / case / interleaved duplicates | **No** | **Yes** | **Yes** |
| Duplicate values preserved | Values kept per name, interleaving/case lost | Yes, separate entries | Yes, separate entries |
| Chunk extensions | **No API; ignored/rejected late** | Yes, if our framing parses size line | Yes |
| Trailers | Readable via Body frames, as lower-cased grouped `HeaderMap` | Yes, exact order/case from our framing | Yes, exact |
| 1xx pass-through | Client: callback observes 103; server: **cannot emit 103 via service** | Yes: loop parses 103 then 200 | Yes: loop parses 103 then 200 |
| Rejection control | Accepts bare LF, missing Host, TE+CL; malformed -> 400 | Parser rejects most malformed heads; **accepts bare LF**; Host/CL/TE checks are ours | Rejects all cases below; full control |
| External crates (probe harness) | 24 (hyper+hyper-util+tokio+http-body-util transitive) | 1 (httparse) | 0 |

MEASURED evidence lines (`results/http-probes.txt`):
- hyper: `hyper-request-observed(preserve_header_case=true): x-mixed: one | x-mixed: three | x-multi: two | host: example`;
  response wire emits `x-mixed: one`, `x-mixed: three`, `x-multi: two`, `host: example`
  (lower-cased, duplicates grouped, interleaving lost; hyper also adds `date`).
  `hyper` exposes `preserve_header_case` but its `HeaderCaseMap` is `pub(crate)` (DOCUMENTED:
  https://docs.rs/hyper/1.13.1/hyper/ext/index.html), so ordinary applications cannot retrieve
  original case/order; measured output confirms lower-casing.
- hyper chunked: `body="hello world" trailers=["x-trailer: one", "x-trailer: two", "x-other: mid"] chunk_extension_api=none`;
  chunk extension flood (17 kB) is not a parser rejection: `HTTP/1.1 200 OK ... body="ERR error reading a body from connection"`.
- hyper 1xx: client callback `["HTTP/1.1 103 Early Hints headers=[\"link: </a>\", \"x-mixed: A\"]"]`,
  final `status=200 OK ... body="hi"`; server attempting a 103 response sends
  `HTTP/1.1 500 Internal Server Error` (wire from `hyper-server-try-send-103`).
- hyper rejections: `bare-lf: HTTP/1.1 200 OK`, `no-host: HTTP/1.1 200 OK`,
  `te-cl-conflict: HTTP/1.1 200 OK`; bare CR, NUL, obs-fold, space-before-colon, bad tchar,
  double-space request line and bad Content-Length get `400 Bad Request`.
- httparse: `headers(order/case)=["X-Mixed: one", "x-multi: two", "Host: example", "X-Mixed: three"]`;
  own framing `chunks=["size=5 ext=\"foo=bar;x=1\" data=\"hello\"", ...] trailers=[("X-Trailer", "one"), ("x-trailer", "two")]`;
  responses parsed as `code=103` then `code=200`; rejects bare CR, NUL, obs-fold, space-before-colon,
  bad tchar, double-space; **`bare-lf: httparse ACCEPT ...`**; no Host/bad CL/TE+CL are accepted by
  httparse and caught by our semantic check (`semantics=Err("missing Host (semantic)")`, etc.).
  Trailing OWS is trimmed (`X-Trail: v  ` -> `X-Trail: v`) by both httparse and our sample parser.
- hand parser: preserves order/case/dups (`X-Mixed: one`, `x-multi: two`, `Host: example`, `X-Mixed: three`),
  exposes `ext="foo=bar;x=1"` and trailers in order/case, parses 103 then 200; `bare-lf: hand REJECT bare LF in start line`
  and rejects every other malformed case, with semantic rejects for missing Host, bad CL and TE+CL.

**Verdict:** choose **httparse + own strict framing/body parser**; use the hand-written parser
as a differential oracle/tests (MEASURED: it rejects bare-LF which httparse accepts). Hyper
cannot preserve wire fidelity through its public API, drops chunk extensions, cannot emit
arbitrary 1xx from a service, and delegates several framing rejections to the application.

## 2. Runtime and io_uring options

Crate liveness checked on crates.io API/GitHub on 2026-12-25/26 (DOCUMENTED:
https://crates.io/crates/<name>, https://github.com/<repo>):
- **tokio 1.55.0** (2026-12-20), **mio 1.2.6** (2026-12-11): active.
- **compio 0.19.2 stable** (2026-08-18; 0.20.0-beta.2, 2026-12-01; commits 2026-12-24): active;
  chosen for the io_uring relay; WSL2 kernel 6.6 ran it (MEASURED).
- **tokio-uring 0.5.0** (2024-05-27, repo last commit 2025-07-07): effectively dormant.
- **monoio 0.2.4** (2024-08-20; repo moved bytedance→monoio-rs, commits to 2026-10-16): stale release.
- **glommio 0.9.0** (2024-03-25; repo last substantive commits 2025-04): dormant for users.

MEASURED (`results/throughput-summary.tsv`, `results/rss-summary.tsv`; command:
`cd spikes/rust-net && ./run.sh`, steps 4–5; each cell is median (min–max) of 5 runs):

| Candidate | Throughput MiB/s (median, min–max) | RSS at 1000 idle kB | Threads | Fds |
| --- | --- | --- | --- | --- |
| tokio-mt (glibc) | 834 (681–1074) | 36224 | 13 | 2007 |
| tokio-ct (12× current-thread, SO_REUSEPORT) | 875 (702–1294) | 36352 | 13 | 2051 |
| tokio-jemalloc | 838 (780–986) | 42368 | 13 | 2007 |
| tokio-mimalloc | 916 (747–1011) | 50836 | 13 | 2007 |
| tokio-native (`-C target-cpu=native`) | 827 (693–926) | 36224 | 13 | 2007 |
| tokio-pgo | 895 (505–1035) | 36224 | 13 | 2007 |
| blocking (thread per direction, 2 threads/conn) | 840 (771–981) | 52864 | 2001 | 4004 |
| epoll (hand-written libc, 12 workers) | 860 (656–968) | 10112 | 13 | 2027 |
| compio (io_uring, 12 runtimes) | 899 (791–928) | 12544 | 25 | 2039 |
| blocking-splice | 993 (669–1038) | 20992 | 2001 | 8004 |
| compio-splice | 740 (561–981) | 5248 | 2025 (2010–2027) | 6039 |

MEASURED: all 55 throughput runs had `remaining_bytes=0` (no truncated transfers). Throughput
medians span only 740–993 MiB/s with very wide ranges; loopback noise swamps runtime
differences. RSS separates them clearly: epoll/compio ~10–13 MB, tokio ~36 MB, blocking
~53 MB (2001 threads). The tokio and blocking relays keep two eager 16 KiB zeroed buffers in
each connection's task/thread, which is the likely cause of their ~30–40 MB excess
(INFERRED from `relay-tokio/src/main.rs` `[0u8; BUF]` vs epoll/compio lazily filled
`Vec::with_capacity`); an idle-buffer allocation fix is the top experiment below.

## 3. splice(2) against userspace copy

Availability by option (DOCUMENTED man 2 splice: one of the descriptors must be a pipe; our
splice implementations route socket → 64 KiB pipe → socket):
- **blocking threads:** yes, direct raw-fd `libc::splice`, implemented in `relay-blocking-splice`.
- **epoll/mio by hand:** yes, raw fds and explicit readiness events (not benchmarked separately).
- **tokio (mt and current-thread):** no first-class splice API; `TcpStream` exposes
  `try_io`/`async_io` for one readiness interest per socket (DOCUMENTED
  https://docs.rs/tokio/1.55.0/tokio/net/struct.TcpStream.html), so splice needs raw fds plus
  custom two-socket readiness handling or moving the tunnel to a blocking task.
- **compio/io_uring:** low-level `compio::driver::op::Splice` exists and was implemented
  (`relay-compio-splice`); high-level `copy_bidirectional_with_sizes` does not use it.
  MEASURED: stderr contained `./run.sh: fork: retry: Resource temporarily unavailable`
  during the run (INFERRED: while spawning the 2000-thread candidates); all candidates
  completed and all 5 runs are present.

MEASURED comparison (table above): blocking splice median 993 vs copy 840 MiB/s (+18% median,
ranges overlap), but it uses 8,004 fds and 2,001 threads; compio splice median 740 vs compio
copy 899 MiB/s (−18%) and at 1000 idle connections reports 2,010 threads (vs compio's 25) —
INFERRED: blocking splice operations are being punted to io_uring worker threads.
**Does it help on loopback here?** No consistent win; on blocking it may help slightly, with
io_uring it hurts and explodes threads/fds. Try splice only with nonblocking operations and
after profiling shows copy CPU/bandwidth is the bottleneck.

## 4. Build time, binary size, profile and allocator effects

MEASURED: `spikes/rust-net/run.sh` step 3 (`cargo clean; cargo build [--release]` around
`date +%s%N`; incremental = `touch src/main.rs; cargo build`). `results/build.tsv`,
`results/incremental-summary.tsv`:

| Build | Cold s | Binary bytes |
| --- | --- | --- |
| dev-cold (default) | 13.30 | 13,153,176 |
| release-cold (default) | 10.98 | 1,044,296 |
| `CARGO_PROFILE_RELEASE_LTO=thin` | 12.75 | 971,632 |
| `CARGO_PROFILE_RELEASE_LTO=fat` | 15.06 | 759,856 |
| `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1` | 13.31 | 853,256 |
| `CARGO_PROFILE_RELEASE_PANIC=abort` | 8.45 | 823,048 |
| `CARGO_PROFILE_RELEASE_OPT_LEVEL=2` | 10.65 | 1,047,952 |
| `CARGO_PROFILE_RELEASE_OPT_LEVEL=s` | 10.16 | 1,046,696 |
| `CARGO_PROFILE_RELEASE_OPT_LEVEL=z` | 13.08 | 1,156,936 |
| `RUSTFLAGS=-C target-cpu=native` | 11.12 | 1,043,608 |
| `RUSTFLAGS=-C link-arg=-fuse-ld=lld` (mold not installed) | 8.95 | 1,044,296 |
| `CARGO_PROFILE_RELEASE_STRIP=true` | 7.87 | 719,912 |
| thin + codegen-units=1 + panic=abort | 11.07 | 688,128 |
| `--features jemalloc` (tikv-jemallocator 0.8.0) | 19.93 | 1,577,840 |
| `--features mimalloc` (mimalloc 3.7.3) | 10.47 | 1,296,640 |
| sccache cold / warm (0.23.0, empty cache then clean rebuild) | 7.68 / 1.00 | 1,044,296 |
| PGO profile-use (instrument + run one 8-conn workload + `llvm-profdata merge`) | 7.07 | 1,014,760 |

MEASURED incremental: dev median **0.27 s** (0.23–0.34); release median **0.77 s** (0.63–0.81).
Allocator effect on runtime (table in §2): jemalloc and mimalloc increase idle RSS from
36,224 to 42,368 / 50,836 kB; mimalloc median throughput 916 vs 834 but ranges overlap;
both add 2 crates and 0.25–0.5 MB binary size. Baseline default glibc is the best measured
RSS/size trade-off.

## 5. Dependencies and supply chain

MEASURED: `cargo tree -e normal --prefix none | sed 's/ (\*)$//' | sed 's/ (proc-macro)$//' |
grep -v ' (/' | sort -u | wc -l` (`results/deps.txt`) and `cargo audit` / `cargo deny check advisories`
(`results/audit.txt`, with exit codes):
- tokio relay: **11 external crates** (lockfile 24 includes optional allocators and OS-specific
  crates; optional allocation features add 2 each → 13 with jemalloc/mimalloc). cargo audit
  scanned 24; `advisories ok`.
- blocking relay: **0 external crates** default (lockfile 2 because optional libc; splice adds 1).
- compio relay: **50 external crates** (lockfile 82); `advisories ok`.
- epoll relay: **1 external crate** (libc 0.2.192; lockfile 2); `advisories ok`.
- HTTP probe/harness: hyper stack **24 external crates** (lockfile 29 includes optional
  httparse and both feature sets; hyper graph includes hyper-util/tokio/http-body-util);
  httparse **1**; hand **0**. All five cargo audit commands exited 0 and cargo deny reported
  `advisories ok` (MEASURED).

## Recommended BASELINE stack

- **Runtime:** `tokio = { version = "1.55.0", features = ["rt-multi-thread", "net", "io-util", "macros"] }`;
  multi-thread runtime, one task per accepted connection, explicit 16 KiB bidirectional copy
  loops; current-thread-per-core only if per-core isolation is required (no measured gain here).
- **HTTP/1.1:** `httparse = "1.10.1"` for request/status/header head parsing, with a small
  in-crate strict framing layer for Content-Length/chunked bodies, chunk extensions, trailers,
  header preservation (order/case/interleaved duplicates), 1xx looping and semantic rejections;
  test it against the hand parser in `http-probe`.
  Do **not** build the proxy on hyper for this workload.
- **Tunnels:** tokio userspace copy baseline; keep `relay-epoll`/hand parser as conformance
  references, not production dependencies.
- **Allocator/build:** glibc default; default Cargo release profile (optionally thin LTO once
  binary-size CI is in place). No `unsafe` in the baseline crate's own code; 12 external
  crates, audits clean.

## Ranked optimisation experiments (metric each should move)

1. **Lazy/pooled tunnel buffers** (allocate copy buffers on first data, or pool/reuse; avoid
   zeroing two 16 KiB buffers per idle connection). Metric: **RSS at 1000 idle connections**
   (expected to collapse tokio's 36 MB toward epoll/compio's 10–13 MB) and cold-start memory.
2. **Idle-connection memory audit / shrink per-connection state** (task struct, split halves,
   buffers, rings). Metric: **RSS per 1000 idle conns and per 512 conns**; compare tokio vs
   epoll/compio 12.5 MB/10.1 MB.
3. **Buffer-sizing and copy loop tuning** (8/16/32 KiB, pooled `Vec<u8>`, vectored reads/writes,
   `copy_bidirectional` comparison). Metric: **relay MiB/s and CPU seconds per GiB**; current
   16 KiB loops have medians 834–993 MiB/s and wide run-to-run noise.
4. **io_uring runtime trial (compio 0.19.2)** if RSS is the binding constraint: measured
   12.5 MB idle RSS and 899 MiB/s median, vs tokio 36 MB; cost 63 external crates, 25 threads,
   beta-moving API; metric: **RSS at 1000 idle conns, throughput, dependency count**.
5. **Nonblocking splice experiment** (blocking-thread splice gave 993 vs 840 MiB/s median,
   +18% within overlap; compio splice was slower and spawned 2010 threads). Metric: **tunnel
   MiB/s, CPU/GiB, threads/fds at 1000 idle tunnels**; only pursue if profiling shows copy cost.
6. **Release profile / size** (measured: `panic=abort` 823 kB, thin LTO 972 kB, strip 720 kB,
   thin+cu1+abort 688 kB vs default 1,044 kB; costs 0–3 s clean build). Metric: **binary size**
   and **cold build time**; avoid fat LTO (15 s, 760 kB) unless deployment size dominates.
7. **PGO / `target-cpu=native`** (PGO 1,014,760 bytes, throughput median 895 vs 834 but noisy;
   native 827 median, no size gain). Metric: **steady-state MiB/s at p50/p95**; keep only if
   repeatable on real NIC traffic, not loopback.
8. **Allocator swap** (jemalloc/mimalloc measured worse idle RSS 42/51 MB vs glibc 36 MB;
   mimalloc throughput 916 vs 834 within noise, +2 crates, +0.25–0.53 MB). Metric: **RSS at
   idle/peak connections, throughput**; glibc stays baseline.
9. **sccache / CI cache** (warm clean rebuild 1.00 s vs 7.68 s cold; dev incremental 0.27 s).
   Metric: **clean CI rebuild wall time**; build-infrastructure only, no runtime change.
10. **Hand-written parser replacement** (only if parser hot in profiles; current httparse+own
    framing already preserves all required fields and has 1 dependency). Metric: **CPU per
    request / p99 latency**; keep differential tests against the hand parser.

## Surprises

- Hyper 1.13.1 with `preserve_header_case(true)` still emits lower-cased, grouped headers and
  accepts bare-LF, missing-Host and TE+CL requests; its service cannot emit a 103 (sends 500).
  That rules it out for an RFC-fidelity proxy despite its maturity.
- httparse accepts bare-LF request lines, while our hand parser rejects them; framing
  strictness must be our code, not the parser's.
- Loopback relay throughput does not separate the runtimes (medians 740–993 MiB/s, ranges
  overlap heavily), whereas 1000-idle RSS differs 5× (10–53 MB).
- compio io_uring is the only actively maintained low-level io_uring runtime found in late
  2026; tokio-uring, monoio and glommio have stale releases. compio-splice's idle thread count
  jumped to 2010 (blocking splice ops occupying io_uring workers), the opposite of its 25-thread
  userspace copy baseline.
- Idle RSS is dominated by eager zeroed 16 KiB buffers (tokio 36 MB, blocking 53 MB), not the
  runtime event loop; this is the first optimisation to try.
