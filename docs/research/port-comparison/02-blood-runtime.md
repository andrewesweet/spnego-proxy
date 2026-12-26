# Blood runtime feasibility for a port of spnego-proxy

> **Superseded in part.** The loopback speeds below crossed WSL's Hyper-V adapter, which hid real
> differences. The Go relay here also used `splice`, because `io.CopyBuffer` between two TCP sockets does.
> Current numbers: [plan](../../plans/port-comparison/plan.md#what-the-research-settled), from
> `spikes/relay-rematch/run.sh`.

**Verdict: feasible with gaps.** Blood 0.0.23 runs a 1000-connection relay on one thread at
~9–10 MB RSS, and a single-threaded `std.sys.Poll` (epoll on Linux) event loop is the right
concurrency design. Blocking-task-per-connection on `std.tasks.PoolTasks` cannot serve 512+
connections: its carrier-slot ceiling is 254 on this 12-vCPU host (253 echo connections, 94–101
relay connections measured). The main gaps are missing socket-option APIs (fillable via C FFI),
no Uring connect operation, and an HTTP parser that does not preserve chunk extensions or
interim 1xx end-to-end. All spikes are under `spikes/blood-net/`; each has a `run.sh` that
rebuilds and reruns it.

## 1. Echo and relay: blocking tasks, Poll, Uring

MEASURED host: Ubuntu 24.04 WSL2, 12 vCPU, 12 GB. Test: open 1000 loopback connections, hold
idle for 1 s, read `/proc/<pid>/status` (`VmRSS`, `Threads`), then send `ping` on all and count
echo replies within 1.5 s. Commands: `./echo_pool/run.sh`, `./echo_poll/run.sh`,
`./echo_uring/run.sh`, `./relay_poll/run.sh`, `./relay_pool/run.sh`, `./relay_uring/run.sh`.

| Design | Echo 1000 idle (RSS / threads / replies) | Relay 1000 idle (RSS / threads / replies) |
|---|---|---|
| (a) blocking + PoolTasks | 7424 kB / 255 / **253** (6.28 s) | 8192 kB / 255 / **94** (7.82 s) |
| (b) Poll epoll event loop | 5248 kB / 1 / **1000** (0.38 s) | 9344 kB / 1 / **1000** (0.33 s) |
| (c) Uring event loop | 5760 kB / 1 / **1000** (0.27 s) | 9984 kB / 1 / **1000** (0.29 s) |

MEASURED half-close (client `shutdown(SHUT_WR)` after sending `abc`): every echo and relay
variant returned `b'abc'` then EOF (`run.sh` output in each spike).

**PoolTasks ceiling.** MEASURED `blood build blood_net.stats.main`: default `width=12
carrier_limit=254`; `BLOOD_THREADS=64` -> `width=64 carrier_limit=254`;
`BLOOD_THREADS=1000` -> `width=254 carrier_limit=254`. With `BLOOD_THREADS=16,64,512,1000`
the echo server still showed 255 threads and 253/1000 replies. DOCUMENTED
(`blood show --docs std.tasks.Tasks`): `carrier_limit` is 254 on 1–16 CPUs, up to 4096, each
carrier reserves an 8 MiB stack; most `std.sys` waits lend their token, but blocked blocking
sockets consume a slot. DOCUMENTED (`blood show --docs std.tasks.PoolTasks`): prefer
`std.sys.Poll` for many concurrent sockets. The relay needs two blocking pump tasks per
connection, hence ~half the ceiling (94–101 measured).

**Uring caveat (MEASURED + DOCUMENTED).** `blood show --sig 'std.sys.Uring*'` shows accept,
recv/send, poll, timeout and cancel operations but **no connect operation** and no
`shutdown_write` (only `shutdown_rd`/`shutdown_rdwr`). `relay_uring.blood` therefore performs a
blocking `std.sys.Net.connect` inside the accept CQE handler and uses
`std.sys.Net.shutdown_write` on the raw fd; it works for loopback benchmarks, but one slow
upstream connect blocks the whole reactor. `URING_PBUF_BYTES` is 16 KiB with a 128-entry ring
(DOCUMENTED), so a 64 KiB relay receives in 16 KiB chunks.

## 2. Socket API coverage and FFI gaps

| Capability | Status and evidence |
|---|---|
| Half-close (`shutdown(SHUT_WR)`) | MEASURED: `std.sys.Net.shutdown_write`; all echo/relay half-close tests passed. |
| Non-blocking connect + timeout | MEASURED: `./connect_probe/run.sh` -> `connect_in_progress=true poll_events=0 wait_ms=200` using `Net.connect_start` + `Poll.wait(Some(200ms))`. DOCUMENTED: `Net.connect(addr, timeout)` and `connect_finish`. |
| Read/write deadlines | GAP: no socket deadline op in `std.sys.Net` (`blood show --sig std.sys.Net`). FFI does it: MEASURED `./ffi_sockets/run.sh` sets `SO_RCVTIMEO` via libc `setsockopt`; blocking recv failed after `elapsed_ms=152` with a 150 ms timeout. `SO_SNDTIMEO` uses the same call. |
| `TCP_NODELAY` | DOCUMENTED: `Net.accept`/`connect` set it; MEASURED `./ffi_sockets/run.sh` `tcp_nodelay=1` via `getsockopt` on an accepted socket. |
| `SO_KEEPALIVE` + period | GAP: not exposed by `std.sys.Net`. FFI fills it: MEASURED `keepalive=1 idle=7 intvl=5 cnt=3` set/read with `setsockopt`/`getsockopt` (`SOL_SOCKET/SO_KEEPALIVE`, `IPPROTO_TCP/TCP_KEEPIDLE,TCP_KEEPINTVL,TCP_KEEPCNT`). |
| `EPOLLRDHUP` / hangup | MEASURED: `strace -e epoll_ctl` on `echo_poll` shows `epoll_ctl(..., EPOLLIN|EPOLLRDHUP, ...)`. `PollEvent.hangup` reports it; `hangup` can arrive with `readable` and buffered data, so drain first, then close (fixed in our echo/relay spikes). |
| `accept4` | MEASURED: `strace` of `echo_poll` shows `accept4(..., SOCK_CLOEXEC|SOCK_NONBLOCK)`; FFI call also works: `accept4_fd=5` in `ffi_sockets`. DOCUMENTED: `accept_nonblocking` uses it. |
| `sendfile` / `splice` | DOCUMENTED: `std.sys.Net.sendfile` (file fd to socket, via `Fs.native_fd`) and `try_sendfile_os`. GAP: no socket-to-socket `splice`. FFI fills it: MEASURED `pipe2_rc=0 splice_rc=6` in `ffi_sockets` (socket -> pipe; `splice` needs a pipe end). |
| `SO_REUSEPORT` | DOCUMENTED: `ListenOptions { reuse_port: true }`; MEASURED `workers.blood` listens successfully with `reuse_addr: true, reuse_port: true`. |
| DNS, several addresses | DOCUMENTED: `std.sys.Dns.resolve(host) -> Vec<str>` preserves resolver order, `SocketAddr.from_dns(Vec<str>, port)` converts all. MEASURED `./dns_probe/run.sh` -> `dns_count=1 127.0.0.1` for `localhost` on this host; API permits several. |

**FFI manifest entries (MEASURED).** Root `spikes/blood-net/package.blood` needs
`ffi: Ffi { symbols: ["setsockopt", "getsockopt", "accept4", "pipe2", "splice"] }`, an
`extern service Posix { fn ... = "c_symbol"; }`, and `provide { Posix }` at the entry. Scalar
structs passed by value become C pointers (`@repr(C)` `I32Box`, `Timeval`); nullable pointers
use `Option<std.ffi.Ptr<T>>`/`MutPtr<T>`. DOCUMENTED (`blood guide ffi`): a fetched dependency
using FFI also needs `allow_ffi: true` (and callbacks listed in `allow_callbacks`).

## 3. Signals and bounded drain

MEASURED `./graceful/run.sh`: `std.sys.Signals.open` watcher (`signalfd` on Linux) registered in
the same `Poll`, listener deregistered **and closed**, then existing connections served until
empty or a `Clock.now()` monotonic deadline. Output: `graceful SIGTERM rc=0 refused_new=True
drain_elapsed=0.501s` with `DRAIN_MS=500`; `graceful SIGINT early-drain rc=0 elapsed=0.000s`
when the client closed immediately. All processes exited 0.

DOCUMENTED (`blood show --docs std.sys.Signals`): on Linux signals are blocked in a thread mask
read from `signalfd`; open watchers **before** spawning worker threads so they inherit the
mask. Note: merely deregistering the listener leaves the kernel listening socket open (new
TCP handshakes still complete); our spike closes the listener fd on drain.

## 4. `pkg/http`: raw headers, framing, trailers, 1xx

Evidence from fetched package source (`~/.cache/blood/v1/pkgs/3d797222…/`; `./http_source/run.sh`):

- **Raw bytes, order and case: YES (low-level parser).** `http.RequestHead.headers` is a
  `std.bytes.Span` pointing into the raw receive buffer (`http.blood:85-112`); the parser does
  not lowercase, reorder or join lines. `http.Request` holds `head` plus owning `rx:
  std.bytes.Bytes` (`app/app.blood:17-34`), and `Request.from_wire` keeps the exact bytes.
  `http.header(rx, head, name)` returns a span into `rx`; first match wins (case-insensitive).
- **Duplicate `Content-Length`:** identical duplicates are accepted and collapsed to one
  `content_length`; differing duplicates are rejected with 400 (`note_content_length_slow`,
  `http.blood:1036-1045`; tests `l3_http_fast_tests.blood:325-336`, `conn_tests.blood:105`).
  The raw header span still contains both lines; the parsed struct does not expose a duplicate
  count separately from `header_count`.
- **Chunk extensions and trailers:** `ChunkedDecoder` implements the RFC 9112 extension grammar
  and limits (`h1/chunked.blood:15-21,392-500`), validates extensions, decodes the body in place
  and exposes only decoded body plus a raw **trailer span** (`WireRequest.trailers`,
  `http.blood:106-115`; `h1/conn.blood:1289-1321`). Chunk boundaries, sizes and extensions are
  not retained and re-emitted; trailers survive separate (`wire_tests.blood:79,121`). The
  high-level `Outcome.Pipe` path explicitly drops hop-by-hop/framing fields and re-frames the
  body (`http.blood:481-485`, `server/pipe.blood`).
- **Interim 1xx:** the client/fetch path skips bounded interim 1xx heads other than 101
  (`h1/conn.blood:744-755`; `h1/fetch.blood:246-315`; test `stream_client_tests.blood:1393`
  asserts 103 then 200 yields final 200). Server write APIs can emit 1xx, but several
  application paths suppress/drop interim responses unless explicitly allowed
  (`server/exchange.blood:105,363-390,865`). A transparent proxy that must forward 103/100
  heads and wire framing needs its own handling or lower-level raw path.

**Conclusion (INFERRED from source):** pkg/http is a strong HTTP/1.1 parser/server and the
low-level `RequestHead`+raw-span API gives exact header order/case/bytes, but it is not a
byte-transparent forward proxy: chunk extensions/boundaries and interim 1xx are lost in the
standard paths, and identical duplicate `Content-Length` is accepted. Plan either to write a
small dedicated HTTP/1.1 parser/framer or to constrain the port to pkg/http's re-framing model.

## 5. Relay throughput vs Go

MEASURED `./bench/run.sh`: 64 KiB buffers per direction, 256 MiB one-way loopback transfer with
a 2-byte ack, Blood `relay_poll` vs a 28-line Go `io.CopyBuffer` relay, 5 alternating runs each:

- Blood: runs 300.3, 324.2, 262.5, 283.9, 319.5 ms -> median **300.3 ms / 852.5 MB/s**;
  range 262.5–324.2 ms / 789.6–975.1 MB/s.
- Go: runs 223.2, 260.8, 231.9, 225.5, 255.4 ms -> median **231.9 ms / 1103.9 MB/s**;
  range 223.2–260.8 ms / 981.7–1146.8 MB/s.

Loopback WSL timings are noisy (an earlier 5-run set was 475.8 vs 488.4 ms, effectively
equal); Blood is in the same class as Go, roughly 75–95 % of Go throughput here.

## 6. CLI flags, JSON logs, monotonic clock, worker loops with atomics

- **Go-style flags (MEASURED `./flags/run.sh`):** hand parser handles `-addr x`, `-addr=x`,
  `--addr x`, `--addr=x`, and durations `30s`, `5m`, `2m30s`; output parsed as JSON, e.g.
  `{"ts_ns":458496180288143,"addr":"x","timeout_ns":30000000000,"flags":3}`. DOCUMENTED:
  `blood map --sig 'std.time.*'` has no duration parser (no `parse_duration`), so this needs
  ~35 custom lines; our spike lacks Go's `ms`/fractional forms.
- **JSON log lines to stderr (MEASURED):** `@derive(std.Json)` + `std.json.encode` +
  `Stdio.eprintln`; run.sh asserts stdout is empty and stderr parses as JSON with expected
  fields.
- **Monotonic clock (MEASURED + DOCUMENTED):** `std.perf.now_ns()` is documented as
  `CLOCK_MONOTONIC` on Linux; atomics spike printed `span_ns=20078133` for a 20 ms sleep.
- **Multi-threaded worker event loops sharing atomics (MEASURED):** `./workers/run.sh` runs 4
  `PoolTasks` workers, each owning its own `Poll`+listener and serving a client:
  `replies=4/4 atomic=4 tasks=4 unique_tids=4`. `./atomics/run.sh` runs 4 workers updating
  `Shared<Atomic<u64>>`: `counter=80000 worker_tids=4`. DOCUMENTED: `Shared<Atomic<T>>`,
  `Mutex<T>`, `Atomic.fetch_add`, orderings; `Shared` is linear and requires `.share()` plus
  release on every path.

## 7. Build facts

MEASURED commands in `./build_facts/run.sh` (relay = `relay_poll`, source changed to force
recompilation; cache state noted):

- Cold compile (`BLOOD_OBJ_CACHE=0`, output removed, std store cache warm): dev **0.16–0.18 s**,
  release **0.17–0.18 s** (3 runs). First dev compile after the store's dev cache was absent
  took **3.46 s**. Warm no-op / cache-hit build: **0.00–0.02 s**.
- Binary size: dev **1,220,936 B** (unstripped); release **410,936 B** (stripped). `ldd` on
  both: only `libc.so.6` and `ld-linux-x86-64.so.2`.
- `--opt` release sizes: 0=841,432; 1=381,448; 2=365,376; 3=410,936; s=292,408; z=279,512.
  Default release equals `--opt 3` (MEASURED), so `--opt` selects LLVM optimisation level;
  `s`/`z` optimise for size. (DOCUMENTED `blood guide perf`: `--opt 3`, `--lto thin` need
  `ld.lld`; `--pgo generate` then `--pgo use=merged.profdata`.)
- `--lto off|thin|full`: sizes 410,936 / 433,024 / 424,408; measured build time off ~0.38 s,
  thin ~16.6 s, full ~15.1 s (fresh LTO builds; LTO increases size here but may help runtime;
  not separately benchmarked).
- `--pgo`: `--pgo generate=DIR` produced an instrumented 290,392 B binary (base flags binary
  169,552 B) and wrote one `default_*.profraw` on exit; `llvm-profdata-18 merge` then
  `--pgo use=…` produced 141,760 B with warning `304 live fn(s) unprofiled across 21/30
  unit(s)`. It instruments for profile-guided optimisation; no runtime gain measured.
- `BLOOD_CPU`: DOCUMENTED default `x86-64-v3`; `native` for host CPU (size 408,832) and
  `generic` for any x86-64 (420,864) both build; `native` printed repeated Clang warnings
  (`'-prefetchwt1'`, `'-avx512pf'`, `'-avx512er'` not recognised on this host). `BLOOD_CPU=bogus`
  crash below.

## 8. Compiler bugs, crashes, misleading diagnostics and missing features

1. **Compiler crash on invalid `BLOOD_CPU` (MEASURED).** Minimal `bug_cpu.blood` (`pub fn main()
   -> u8 { 0 }`), command `BLOOD_CPU=bogus blood build blood_net.bug_cpu.main --release -o
   /tmp/x`: exit **134 (SIGABRT)**, `LLVM ERROR: 64-bit code requested on a subtarget that
   doesn't support it!` plus `blood crash: SIGABRT`, stack trace; should be a diagnostic.
2. **Noisy repeated `BLOOD_CPU=native` warnings (MEASURED).** Same minimal program emits dozens
   of `'-prefetchwt1' is not a recognized feature for this target` lines (and avx512pf/er),
   sometimes interleaved/duplicated; build still succeeds.
3. **`BLOOD_OBJ_CACHE=<absolute writable dir>` ignored (MEASURED).** `mkdir /tmp/x; BLOOD_OBJ_CACHE=/tmp/x blood
   build ...` -> `blood: ignoring BLOOD_OBJ_CACHE (directory is not usable); object cache
   disabled`; same for a directory under `~/.cache/blood`. Only `0` behaves as documented;
   the diagnostic gives no reason.
4. **Entry lookup diagnostic (MEASURED).** `blood build probe.main` -> `expected exactly one
   build entry: probe.main`; the working spelling is `blood_net.probe.main`. The message does
   not say the namespace is required.
5. **`try expr catch` misleading error (MEASURED).** Writing `let n = try f() catch {
   std.sys.IoError { .. } => 0 }` when `f` fails `IoError` yields `unreachable_catch_arm: no
   failure reaches this catch`; removing the extra `try` fixes it.
6. **Missing std features (DOCUMENTED):** no Go-style duration parser (`std.time`); no socket
   options (keepalive/deadlines) in `std.sys.Net`; no `splice`; `Uring` lacks connect and
   `shutdown_write`; `Uring` provided buffers are 16 KiB; `Map.keys_view().clone()` still
   borrows the map (`live_view` error; copy keys into a new `Vec` instead).
7. **`blood pkg add http` workflow gap (MEASURED).** Non-interactive `blood pkg add http
   --caps ...` exits 3 with `authority_required` and modifies nothing; manual `deps` +
   `grants` in `package.blood` then `blood pkg lock` worked.

## Recommendation and largest risks

**Recommended design:** one thread per event loop running `std.sys.Poll` (epoll on Linux,
kqueue on macOS) with nonblocking listeners/sockets, `accept_nonblocking`/`accept4`,
`connect_start`/`connect_finish` + timer wheel, per-connection state and 64 KiB per-direction
`std.bytes.Bytes` buffers, `SignalWatcher.poll_fd` registered in the same poller for
SIGTERM/SIGINT, graceful drain by closing the listener and bounding existing connections with
`Clock.now()` deadlines. Use one loop initially; if CPU-bound, run N loops with `SO_REUSEPORT`
and `Shared<Atomic<u64>>` metrics. Keep `PoolTasks` only for short CPU work or modest blocking
work (≤~200 connections), never per-connection blocking sockets at 512+. Reuse pkg/http's
`RequestHead`/`WireRequest` only if re-framing is acceptable; otherwise write a dedicated
HTTP/1.1 parser/framer using the same raw-span approach. Uring is viable as an optional fast
path only after adding connect/cancellation via Poll fallback or FFI.

**Three largest risks:**
1. **Event-loop blocking operations:** Uring has no connect operation, and DNS/connect helpers
   (including pkg/http host lookup) can block the sole reactor thread; blocking connects or
   resolver calls stall every connection. Timeouts and nonblocking completion are mandatory.
2. **HTTP/1.1 wire transparency:** pkg/http decodes chunked bodies in place (drops chunk
   extensions/boundaries), skips interim 1xx except 101 on client paths, and accepts identical
   duplicate `Content-Length`; a forwarding proxy needs its own parser/framer or explicit
   policy where these differ from Go `net/http`.
3. **Pre-alpha runtime maturity:** compiler crashes/noisy diagnostics on CPU flags, missing
   socket option APIs requiring manual FFI manifests, and a hard PoolTasks carrier ceiling
   (254 slots/255 threads on this host); subtle epoll/Uring shutdown ordering (do not
   `shutdown_write` until in-flight sends drain; handle `EPOLLRDHUP` after reading) caused
   dropped bytes in our early spikes until fixed.
