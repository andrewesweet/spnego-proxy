# Optimisation log of the Rust port

## Round one, 26 December 2026

### What the profiles of `baseline/rust` said

Recorded with `perf record -e cpu-clock` and `strace -c -f`, one core, the lab's own load.

| Scenario | Finding | Idea |
| --- | --- | --- |
| S1max | libc's `malloc` family is part of 14 % in libc, `response_head` 6.4 %, `parse_request` 4.3 %, formatting 3.3 %. The kernel has 57 %. Each request costs 2 `recv` and 2 `send`, which is the least a proxy can do without batching. | 1, 8 |
| S2 | The credential thread takes 22 %. `gss_init_sec_context` is 18.5 %, of which 6.1 % reads the Kerberos configuration again and 5.9 % makes the request itself. Each tunnel costs 4 `access` and 4 `newfstatat`. Many `futex` calls hand work between threads. | 3, 5, 6 |
| S3 | Copying out of the kernel 15.6 %, clearing pages 8.4 %, copying in 3.7 % | 7 |
| S4 | Copying out of the kernel 18 %, clearing pages 10.6 %, copying in 3.6 %. Each call moves 16 KiB. | 2, 4 |
| S5 | 51.2 kB of memory for each tunnel: two copy buffers of 16 KiB and the buffers that read the heads | 2 |

### The ideas

Each row compares a build with the one before it, so ideas 2 to 8 stand on the kept and tried ideas
above them. Every race had 6 blocks on one core, at 5545 requests and 1300 tunnels a second. Before
and after are medians, and the interval is the 95 % interval of the ratio. The races ran S1, S1max,
S2, S4 and S5, and also S8 for ideas 1 and 3, and S3 and S6 for ideas 7 and 8. Ideas 5 and 6 shared
one race of three binaries, and so did 7 and 8. Six blocks cover all six orders of three.

| # | Technique | Metric | Before | After | Ratio and interval | Needs from the system | Race, minutes | Lines | |
| --- | --- | --- | ---: | ---: | --- | --- | ---: | --- | --- |
| 1 | Fat link-time optimisation, one codegen unit | S1max requests/s | 84 850 | 93 530 | 1.088 [1.081, 1.168] | nothing | 6 | +4 | kept |
| 2 | One 64 KiB copy buffer for each thread, none for a tunnel | S5 loaded PSS, MiB | 52.84 | 14.31 | 0.270 [0.257, 0.299] | nothing | 7 | +185 −25 | kept |
| | | S4 CPU s/GiB | 0.4086 | 0.2908 | 0.713 [0.706, 0.722] | | | | |
| 3 | `krb5_mk_req_extended` and own SPNEGO framing in place of GSSAPI | S2 CPU ms/tunnel | 0.2341 | 0.1938 | 0.824 [0.778, 0.882] | MIT libkrb5, no longer libgssapi | 6 | +213 −294 | kept |
| 4 | `splice(2)` for bulk data in tunnels | S4 CPU s/GiB | 0.2864 | 0.1787 | 0.620 [0.608, 0.634] | Linux `splice`, one pipe for each busy direction | 5 | +255 −15 | kept |
| 5 | Tokens made on the serving thread, with lent tickets | S2 CPU ms/tunnel | 0.2076 | 0.1888 | 0.939 [0.886, 0.960] | nothing | 9, with 6 | +120 −19 | kept |
| 6 | One runtime for each thread, connections stay on theirs | S1max requests/s | 93 170 | 99 800 | 1.075 [1.020, 1.099] | nothing | with 5 | +148 −9 | reverted |
| | | S2 CPU ms/tunnel | 0.1888 | 0.1773 | 0.935 [0.894, 0.976] | | | | |
| | | S5 loaded PSS, MiB | 13.78 | 20.87 | **1.531 [1.202, 1.821]** | | | | |
| 7 | `splice(2)` for large HTTP bodies | S3 download CPU s/GiB | 0.4794 | 0.2574 | 0.537 [0.532, 0.543] | Linux `splice`, one pipe for each busy direction | 16, with 8 | +270 −42 | kept |
| | | S3 upload CPU s/GiB | 0.4916 | 0.2638 | 0.536 [0.530, 0.540] | | | | |
| 8 | Header fields as offsets, one output buffer for each thread | S1max requests/s | 102 300 | 114 500 | 1.131 [1.086, 1.144] | nothing | with 7 | +301 −120 | kept |
| | | S1 CPU s/1000 | 0.0467 | 0.0446 | 0.964 [0.927, 0.986] | | | | |

### Time and lines per idea

All eight ideas were written in the first 27 minutes of the round. The log records the race
times above. Count the 9 minutes for ideas 5 and 6 once, and the 16 minutes for 7 and 8 once.
The commits give no start times. Ideas 1 and 2 have the same author timestamp, and all eight
have the same committer timestamp.

| Idea | Commit | Implementation time | Lines in `tests/` | All lines |
| --- | --- | --- | ---: | ---: |
| 1 | `b1f0bd7` | not recorded | +0 −0 | +4 −0 |
| 2 | `2fb2a36` | not recorded | +0 −0 | +185 −25 |
| 3 | `51df305` | not recorded | +0 −0 | +213 −294 |
| 4 | `300e89c` | not recorded | +111 −1 | +366 −16 |
| 5 | `b739995` | not recorded | +0 −0 | +120 −19 |
| 6 | `503e4df` | not recorded | +10 −1 | +158 −10 |
| 7 | `74e2bca` | not recorded | +8 −2 | +278 −44 |
| 8 | `c43c0eb` | not recorded | +7 −5 | +309 −125 |

Each count compares the idea commit with its parent under `ports/rust/`. The race table
excludes `tests/` and lock files. The totals here include both. Only idea 8 changed
`Cargo.lock` (+1). Both tables count its changes to the fuzz targets (+3 −3).
The counts exclude the later review changes in `a30f9bf` and the reversal of idea 6 in `087b5ad`.

### Why idea 6 was reverted

Idea 6 gained in S1max and S2, but the process kept its memory after the tunnels had closed: 20.9 MiB
against 8.5 MiB. What I infer, and have not measured, is that the sessions then allocate from glibc's
main heap, which shrinks only from its end. Ideas 7 and 8 were raced on top of idea 6 and not again
without it. The race of the whole round below covers the combination that is kept.

### The whole round against `baseline/rust`

This race checks the combination that is kept. It chose nothing. 6 blocks, one core, all with the lab
as it was before 136a873. The ratio is new over old. S5 and S7 have since changed in the lab, so
their figures here are old and cannot be compared with later ones.

| Scenario | Metric | Baseline | Round one | Ratio and interval |
| --- | --- | ---: | ---: | --- |
| S1 | `cpu_per_1k` | 0.05144 | 0.04533 | 0.873 [0.837, 0.946] |
| S1 | `p50_ms` | 0.1946 | 0.19 | 0.974 [0.971, 0.989] |
| S1 | `p99_ms` | 0.3953 | 0.4004 | 0.920 [0.709, 1.724] |
| S1max | `throughput_rps` | 84 910 | 106 600 | 1.255 [1.235, 1.287] |
| S2 | `cpu_ms_per_tunnel` | 0.2634 | 0.1971 | 0.750 [0.710, 0.806] |
| S2 | `p50_ms` | 0.4864 | 0.4413 | 0.910 [0.899, 0.924] |
| S2 | `p99_ms` | 1.389 | 0.8878 | 0.688 [0.205, 0.973] |
| S3 | `download_cpu_sec_per_gib` | 0.4983 | 0.2609 | 0.525 [0.519, 0.526] |
| S3 | `upload_cpu_sec_per_gib` | 0.5062 | 0.264 | 0.522 [0.518, 0.526] |
| S4 | `cpu_sec_per_gib` | 0.421 | 0.1791 | 0.425 [0.423, 0.429] |
| S5 | `idle_pss_mib` | 4.304 | 3.921 | 0.888 [0.858, 0.938] |
| S5 | `loaded_cgroup_mib` | 56.38 | 15.83 | 0.281 [0.262, 0.305] |
| S5 | `loaded_pss_mib` | 53.46 | 12.58 | 0.236 [0.224, 0.256] |
| S6 | `p99_ms` | 0.3379 | 0.427 | 1.120 [1.078, 1.372] |
| S7 | `goodput_2x_share` | 0.9814 | 0.9973 | 1.007 [1.000, 1.025] |
| S7 | `recovery_ms` | 1 000 | 1 000 | 1.000 [1.000, 1.000] |
| S8 | `startup_ms` | 44.35 | 44.26 | 0.990 [0.983, 1.017] |

In S3 and S4 the load generator was at its limit beside the new version, so there is no throughput
to compare. S6 was worse in all 6 blocks of this race. A second race of 12 blocks did not repeat it:
0.485 ms against 0.483 ms, 1.021 [0.917, 1.112]. No row of either race was invalid.

On two cores, 6 blocks, at 7830 requests and 2280 tunnels a second:

| Scenario | Metric | Baseline | Round one | Ratio and interval |
| --- | --- | ---: | ---: | --- |
| S1 | `cpu_per_1k` | 0.06036 | 0.05632 | 0.935 [0.850, 1.041] |
| S1 | `p50_ms` | 0.2043 | 0.1966 | 0.969 [0.936, 1.046] |
| S1 | `p99_ms` | 0.5514 | 0.5463 | 0.993 [0.589, 19.231] |
| S1max | `throughput_rps` | 128 900 | 161 800 | 1.241 [1.163, 1.307] |
| S2 | `cpu_ms_per_tunnel` | 0.385 | 0.2828 | 0.732 [0.720, 0.818] |
| S2 | `p50_ms` | 0.5878 | 0.4598 | 0.787 [0.772, 0.909] |
| S2 | `p99_ms` | 1.315 | 1.072 | 0.895 [0.570, 25.000] |
| S3 | `download_cpu_sec_per_gib` | 0.6356 | 0.3186 | 0.498 [0.487, 0.520] |
| S3 | `upload_cpu_sec_per_gib` | 0.6279 | 0.3284 | 0.522 [0.501, 0.549] |
| S4 | `cpu_sec_per_gib` | 0.511 | 0.2717 | 0.533 [0.526, 0.541] |

The wide p99 intervals come from two rows of the new version, with 242 ms and 719 ms. A second race of
S1 and S2 on two cores, with 12 blocks, had such pauses in both versions: 448, 494 and 895 ms in the
baseline, and 593, 673 and 799 ms in the new version. Its S2 gave 0.735 [0.718, 0.781] for
`cpu_ms_per_tunnel` and 0.794 [0.110, 1.195] for `p99_ms`. The first of the two baseline rows of S1 is
valid and the other is not, so S1 lacks a pair.

The pauses belong to the machine. A timer there returns page cache to Windows about every 62 seconds.
In the nine races of this round with S1 or S2, all 8 valid rows with a p99 above 100 ms had a trim that
reclaimed memory while they ran. None of the 245 rows without a trim had such a p99. Of the 15 rows
with a trim that reclaimed memory, 7 had no pause, all of them on one core. How a trim holds up the
traffic was not looked into. No CPU stopped for more than 53 ms during the second race.

With a round trip of 500 µs, 6 blocks on one core, at 4360 requests and 650 tunnels a second. One
baseline row of S2 was invalid because one tunnel failed, so S2 lacks a pair:

| Scenario | Metric | Baseline | Round one | Ratio and interval |
| --- | --- | ---: | ---: | --- |
| S1 | `cpu_per_1k` | 0.03742 | 0.02914 | 0.767 [0.659, 0.867] |
| S1 | `p50_ms` | 1.241 | 1.233 | 0.990 [0.978, 0.997] |
| S1 | `p99_ms` | 1.626 | 1.569 | 1.012 [0.609, 1.218] |
| S2 | `cpu_ms_per_tunnel` | 0.223 | 0.1465 | not measured |
| S2 | `p50_ms` | 3.629 | 3.547 | not measured |
| S2 | `p99_ms` | 5.423 | 3.957 | not measured |
| S8 | `startup_ms` | 46.65 | 46.49 | 0.994 [0.991, 1.008] |

### Review

One review by a second model read the whole round before the races ended. It had seven findings, and
all were right:

1. After a spliced body, tokio's budget for the task was used up. The check for stray bytes on a
   connection kept for reuse then saw silence (STD-I3).
2. Lent tickets let requests past an open breaker (FEAT-BREAKER-1, -2 and -4).
3. A worker thread that failed to start dropped its runtime on the accepting thread, which panics.
4. A system without a free pipe broke the connection. It is copied now.
5. A tunnel with one side finished kept an empty pipe.
6. Worker threads never ended.
7. A client that could not move to its worker was dropped without a log line.

Findings 3, 6 and 7 went away with idea 6. I also found that one busy direction of a tunnel could
always go first and use up the budget, so the directions take turns now. The session tests caught a
mistake in the repair of finding 4: tokio's own "would block" error has no error code, and every
spliced body failed. Both the session and the tunnel tests pass with `strace` injecting `EMFILE` into
`pipe2` and `EINVAL` into `splice`.

### `unsafe` and C

| | Baseline | After round one |
| --- | ---: | ---: |
| `unsafe` in `auth/krb5.rs` | 28 | 25 |
| `unsafe` in `splice.rs` | | 3 |
| `unsafe` in `main.rs` | 1 | 1 |
| Lines of C | 0 | 0 |

Not counted is the `unsafe extern` block that declares the C functions, one before and after. In
`krb5.rs`, 24 are calls into libkrb5, views of what it returned and zeroed structures for it to fill.
One is `unsafe impl Send for Press`: a set of tickets with its context may move between threads,
because a mutex lets one thread use it at a time. In `splice.rs` they are `pipe2`, taking ownership
of the two descriptors, and `splice`. In `main.rs` it is `set_var` before any other thread exists.

## Round two, part A, 27 December 2026

Astra led this round, DeepSeek wrote tests and drafted documentation, and Opus reviewed it.
Round one had Opus leading and Astra reviewing. This part changes behaviour for contract v2.2.
There was no race and no new optimisation.

### Cost and choices

These are approximate minutes of implementation and local diagnosis, excluding waits for the
shared machine. The line counts are additions and deletions including tests, by group of commits.
HTTP includes the common flags and error mapping. Authentication includes the authenticated
connection exemption. The native checks count with the groups that added them. CONNECT includes transport and scheduling.
The counts include review changes on top of the first pass, so the net diff is smaller. The README and this log are separate.

| Group | Lines added | Lines removed | Minutes |
| --- | ---: | ---: | ---: |
| HTTP, CLI and routing | 1209 | 264 | 7 |
| Breaker, proofs and Kerberos | 1797 | 574 | 16 |
| CONNECT, relay and shutdown | 1118 | 181 | 12 |
| KDC discovery, including both lock files | 749 | 55 | 8 |

**HTTP.** Keep the raw request head until the parser has ruled on it. This lets TRACE preserve
octets and remove entire sensitive fields. Check for the head limit while looking for the empty
line, so a body or pipelined request already in the buffer does not count. Record request
consumption and interim responses separately to decide whether a local error allows another
request. The wire cases caught changes to public error text. Tests exposed an interim response
left unread and the host timing out connections to unused ports. The wording test now renders
that error directly and still drives malformed replies through real sockets.

**Breaker.** One thread owns the KDC exchange. All callers waiting for it share one outcome.
The current service ticket lives separately under a mutex so minting an authenticator never
waits for a network response. Keep the old service ticket across a failed refresh. Choose
non-renewable TGTs and log in again at five sixths of their lifetime. A proof is made from
the value checked immediately before use. Its keyed digest survives a file edit. A monotonic
clock measures pauses. An atomic microsecond counter disambiguates authenticator times across
wall-clock steps.

MIT's high-level calls hide retries and their deadlines. Its step API lets the proxy control
TCP framing, proof sendings and a single 30 s deadline while MIT builds and validates the
messages. It uses TCP to reach KDCs. It does not implement KDC proxies. The held-ticket
and error cases exposed a second TGS exchange
after a definitive KDC error. Decoding that error before the next step keeps the original
cause and prevents reuse of a retired TGT.

**CONNECT.** A fresh connection on a 407 avoids draining an arbitrary challenge body before
retrying. Separate semaphores bound service and total places. Two independent flows include
the agreement head in the download queue, so an upload can start while the client is slow.
Arm abortive close at commitment and disarm it on clean completion. A drop guard records the
first cause and byte counts even when the shutdown deadline cancels the session. The first
generated tunnel run rejected two TLS 1.2 half-closes. Rust method resolution had selected a
default on a mutable reference, losing the negotiated version. Delegating that method fixed
both. The shutdown cases caught the five-second CONNECT drain being applied to ordinary HTTP.
Shuttle exercised 2,000 schedules with an in-memory relay. Only TCP peers need an abort probe.

### Unsafe code and foreign interfaces

No C source was added. New unsafe operations in `auth/krb5.rs` call MIT's profile reader and
release the profile and string list, allocate and free options for non-renewable credentials,
supply the checked password, drive AS and TGS steps, decode and free KDC errors, initialise
and free the TGS handle, zero the plain credential output structure, copy the service ticket
and set the clock of its private context. `Send` on `Ticket` replaces the previous wrapper.
A ticket owns the only reference to its independent MIT context and a mutex serialises access.
In `tunnel.rs`, Linux `ioctl(TIOCOUTQ)` reads one integer from a live borrowed socket to tell
when a reset can no longer discard unacknowledged bytes. Each call has its safety argument
beside it.

### Review and evidence

Opus found that a silent first KDC could consume the entire deadline. The transport now
apportions time among configured hosts, prefers the last responsive one and never repeats a
password proof on failover. A local two-server test covers a dropped first reply. Error 91
continues one pre-authentication exchange. Error 24 after a proof stops it before MIT can
switch methods. Other service errors allow MIT's referral fallback, except when the ticket
must be retired or treated as suspect. The pause now starts at the end of the whole attempt.
A blocked worker can be cancelled before the runtime stops. An unwinding worker releases its
waiters.

The review originally recommended a refresh on a reused connection. The subsequent
FEAT-KEEPALIVE-2 ruling exempts an authenticated plain connection. Its test now checks
both a due ticket and an open breaker after expiry. A first write accepting no bytes can
fall back to a fresh authenticated connection. No partially sent request is replayed.

A TLS 1.2 peer may stop reading while it closes. Attempt the reply immediately and complete
the download even if buffered ciphertext cannot flush. Tests cover a blocked upload, normal
half-close and an upstream reset. The native runner combines stderr and stdout. Buffering
Cargo's stdout until each affected command returns keeps JSON diagnostics from splitting a
test name from its verdict. Both streams and the command's exit status are preserved.

Linux exercises the password provider, including missing credentials, and rejects an attempt
to use native login here. FEAT-AUTH-10 remains NOT-COVERED. This port has no macOS GSS-API
provider. Linux cannot verify the default macOS cache or the errors it reports. BREAKER-6
rules out probing it at startup. The orchestrator will arrange the separate macOS trial.

The full wire run found two admission failures, FEAT-ERRORS-1 and FEAT-RULE-44. A listener
waiting in `accept` could hold the last free service slot while an accepted client waited
for it. Reserving total capacity first and assigning service slots after accept passed both
cases. A regression test releases an idle connection and asks the next one for a local error.

### KDC discovery

The later BREAKER-17 demand adds one MIT FFI binding, `profile_get_boolean`. It uses the
live profile and a writable integer inside the existing unsafe block. Listed KDCs take
precedence. With no entry the proxy defaults to no discovery. An explicit true selects
the `domain` crate for TCP SRV ordering and address lookup. The crate handles parsing and
weighting. Its default fallback to the bare realm would be wrong on an empty answer. A
sentinel port of zero keeps that fallback out of the connection list.

The resolver starts its own transport tasks. The login thread owns a temporary Tokio
runtime for discovery so that retries cannot survive the deadline or cancellation. This
costs a runtime per DNS-backed exchange. A scripted local resolver and TCP servers test
priority, failover, port selection, root and empty answers and expiry. Isolated child
processes exercise the MIT settings and listed-host precedence without changing the
test runner's environment. Opus reviewed the earlier implementation before this new rule.

### Part A checks

The release binary passed 580 breaker and 1,570 tunnel scenarios on seeds 1, 2, 3, 17
and 73 with `-known none`. No verdict was undecided. Seed 1 ran with the v2.1 lab before
the catalogue update. The generators and judge for these traces did not change. The other
four seeds ran with v2.2. An interrupted batch was discarded and the remaining commands
took the lock separately.

The v2.2 toolchain, formatting, lint and test checks passed. The native runner passed
17 rules, including FEAT-RULE-49. Only the macOS rule described above remains uncovered.
All 224 v2.2 wire rules passed, including authenticated reuse with an open breaker and
the checks of authenticator times. There were no unmeasured wire verdicts.

### Handover after part A

PR #369 merged Rust head `7621187` into `lab/port-comparison` at `b80f6ac`. The merge
left the Rust sources and contestant manifest unchanged. The orchestrator independently
confirmed the v2.2 check, 224 wire passes and 17 native passes. FEAT-AUTH-10 remains
uncovered on Linux. Seeds 9201 and 9202 gave 859 accepted, one undecided and no rejections.

The undecided trace was tunnel seed 9201, scenario 176. A TLS 1.2 client paused with
about 6 MB held, then resumed. One byte arrived 1.3 s late. The trace could not tell
where it waited. Nine of the first 100 repeats were undecided, all in the first batch
of 24. Another 200 repeats and three full runs of the seed were clean. The orchestrator
suspects a laptop stall. If it recurs, keep the trace and report it to the orchestrator.

Wait for the orchestrator to confirm the v2.3 wording before starting the six library
requirements. Part B needs a separate go-ahead. Run one lab command per lock acquisition.

## Library rules before part B, 27 December 2026

Contract v2.3 added LIBRARY-1 to 8. The two initial failures were FEAT-RULE-54 and
FEAT-RULE-57. The follow-up checks also exposed a clock error under LIBRARY-6.
No race or optimisation was part of this step.

| Group | Added | Removed | Approximate minutes |
| --- | ---: | ---: | ---: |
| Address fallback including KDCs | 247 | 31 | 4 |
| Breaker cause and encryption type checks | 74 | 7 | 2 |
| Ticket times and proof accounting | 126 | 3 | 3 |
| TLS policy checks | 60 | 0 | 2 |

Counts are net source and test changes since part A. Times exclude the interruption,
lab queue and full checks. Astra implemented the step. Opus reviewed the first dial change.

### Address fallback

Tokio's slice connect tries addresses in order. A silent first address could spend all
of C, or the KDC host's entire share of L. Dividing time equally fixed the wire cases.
Opus pointed out that it also discarded slow sockets too soon and repeated the delay at
each KDC exchange. Instead, give the first address up to 250 ms, shorten this delay
when time is scarce, and try the other family next. Keep two pending sockets at most.
A third replaces the oldest, so a particularly slow address can still lose its turn.
A refusal advances immediately. Once TCP connects only the winner carries application
bytes. There is no replay after a TLS failure or after sending a password proof.

The resolver still uses the system host table and search policy on both proxy routes.
A paused Tokio clock tests stagger, refusal and total time including a one-second cap.
A real SRV test fills a TCP accept queue and uses the second address of the same target.
For a further wire check, a temporary launcher passed FEAT-RULE-57 first with
`-dial-timeout 1s`, then with `-tunnel-setup-timeout 1s`. Both runs passed.

### Kerberos

Log the original failure on transitions to open, before mapping a temporary error to
the public breaker response. A subprocess test reads JSON for opening and reopening.
A disposable MIT 1.20.1 KDC recorded six configurations. Each explicit AS or TGS
list overrode `permitted_enctypes` independently, preserving order. The service
principal still uses MIT's host-to-realm mapping, independently of the login realm.

With a KDC 90 s behind and a 5 s tolerance the previous binary forwarded two requests.
With the KDC ahead it refused, but only after asking for service tickets. MIT can
adjust the context's clock. Compare each new grant with local wall time before
caching or use. The only new unsafe block gets and releases the MIT profile and calls
the new FFI binding `profile_get_integer` for `clockskew`. Its output is a live
integer and the keys are static C strings. No C source was added.

Tested both signs of 90 s, first on the login KDC and then on a separate service
realm. Two requests were refused at 5 s and both passed at 180 s in each configuration.
With a one-proof budget, two locally refused TGTs produced two accepted proofs and
no TGS request. Refused service tickets kept the good TGT and needed only one proof.
With `kdc_timesync = 0`, MIT itself rejected the decrypted AS grant for skew. Counting
that as an accepted proof required handling its local KDCREP_SKEW result too.

### TLS

The verifier uses a fresh root store for a custom bundle. The handshake uses the proxy
host for identity and sends DNS SNI even in insecure mode. Tests trust only an issuing
CA, with the server sending just the leaf. Exact names and a full wildcard passed.
A partial wildcard failed. A separate TLS 1.2 and 1.3 fixture supplied a signed CRL
in the bundle and a signed revoked OCSP staple. Both requests reached the upstream.
The README records this absence of revocation checks.

### Gate

The release passed all 234 wire rules in the full v2.3 run. After merging the
v2.3.1 cases, the same binary passed FEAT-RULE-50 through 59 again, including the
new clock, CA, wildcard and short timeout checks. The other wire cases did not change.
The toolchain, format, lint and test checks passed. Native passed 17 rules. Only
FEAT-AUTH-10 remains uncovered on Linux. With the corrected TCP counters, seeds 23
and 97 and `-known none`, the lab accepted 628 tunnel and 232 breaker scenarios.
None were rejected or undecided. Part B still awaits the orchestrator's go-ahead.

### Minimum interval between overlapping attempts

Review against RFC 8305 §5 found that a short deadline could reduce the interval
below 10 ms. With a paused clock, a silent socket, a refusal and a working address
started at 0, 8 and 8 ms under a 24 ms limit. They now start at 0, 10 and 20 ms.
With a 9 ms limit only the first starts and the dial times out at 9 ms. A refusal
still advances immediately when no socket remains pending. Both new tests failed
before the change and passed afterwards. The full Rust check and the v2.3.1
FEAT-RULE-57 wire cases passed.

### Shared Linux host, 27 December 2026

The host reported Ubuntu 24.04.5 LTS, Linux 6.8.0-163-generic, eight logical CPUs
and an AMD EPYC 9375F. The tools were Rust 1.101.0, Go 1.27.5 and MIT Kerberos
1.20.1. We fetched the locked crates before running the lab in its private network
with `LAB_NET` unset. The release build targeted x86-64-v3.

With the 10 ms change in `61c58eb` and the lab at `5b98570` (contract v2.3.1),
the toolchain, format, lint and test checks passed. All 234 wire demands passed,
including FEAT-RULE-50 to 59. None were unmeasured. Native checks passed 17 demands.
Only FEAT-AUTH-10 was NOT-COVERED. It needs macOS.

With `-known none`, seeds 431 and 829 each gave 314 accepted tunnel scenarios
and 116 accepted breaker scenarios. There were no rejections, undecided verdicts
or tool errors. The change added no `unsafe`, FFI calls or C. We ran no races.

### Contract v2.3.2 on the same host

After merging `8ba2982`, we repeated the checks without changing the Rust code.
All 234 wire demands passed. None were unmeasured. All 43 library cases passed,
including `library-name-families-ready-direct` and `library-name-families-ready-upstream`
under FEAT-RULE-57. Both exercise CONNECT with IPv4 and IPv6 ready at the same time.

The toolchain, format, lint and test checks passed. Native checks passed 17 demands.
Only FEAT-AUTH-10 remained NOT-COVERED. With `-known none` on seeds 431 and 829,
the lab again accepted all 628 tunnel and 232 breaker scenarios without tool errors.

### TUNNEL-4, 27 December 2026

Two new session tests failed before `ce1c731`. A successful upstream CONNECT lost
end-to-end fields. In a received `Via`, the byte `ff` became `ef bf bd`. A `Via`
named by `Connection` survived. The proxy also omitted the receipt date.

The ordinary response writer now prepares the agreement without HTTP body framing.
It keeps the upstream reason phrase, filters the fields and appends our `Via`.
It supplies a missing `Date` at receipt. Both tests passed, including repeated
fields, a supplied date and the first two tunnel bytes. The direct 200 matched
its previous bytes exactly. No new `unsafe`, FFI calls or C were needed.

The test in `99bdb98` parses and validates zero for each of `-dial-timeout`,
`-keepalive`, `-read-timeout`, `-response-timeout`, `-idle-timeout` and
`-tunnel-setup-timeout` separately. Each cleared only its own session setting.

On contract v2.3.2 the Rust checks and all 234 wire demands passed. None were
unmeasured. Native checks passed 17 demands. Only FEAT-AUTH-10 remained uncovered.
Tunnel seed 431 with `-known none` gave 314 accepts and no undecided verdicts.
This catalogue did not yet test the missing agreement fields.

### Malformed chunked responses, 27 December 2026

Before `2f4ceab` the first bare LF test got a reset while reading the response
head. The proxy had parsed the 200 but had written none of it. The output buffer
now records whether it has written to the client. A malformed chunk before that
point replaces the buffered response with 502 `http_protocol_error`. The usual
HTTP-14 rules decide reuse. A prior 103 allows the 502 but prevents reuse.

The Rust socket tests covered both routes with HTTP/1.1 and HTTP/1.0 clients.
All 20 bare LF cases gave 502 when the fault arrived with the head. These covered
ordinary and last chunk sizes with and without extensions, and the end of the data.
Bad sizes, a wrong data terminator and a malformed trailer also gave 502.

Across both routes, all 16 persistent GETs without a prior 103 kept the client
connection after the 502. Each next request opened a new server connection.
After a complete fixed-length or chunked POST to the upstream proxy, a bad
chunk also gave 502 and the pipelined GET received its own 200.

After the client read the 200, malformed chunks and early EOF caused a reset
without a second status or a last chunk. The proxy flushes before reading again,
so it has already sent the head when it learns of EOF. An in-memory test also
forced the head out by filling the buffer before a bad chunk end.

The Rust checks and all 234 v2.3.3 wire demands passed. None were unmeasured.
Native checks passed 17 demands. Only FEAT-AUTH-10 remained uncovered.
The chunk cases above were local tests. No new `unsafe`, FFI calls or C were needed.

### A password file that stops answering, 27 December 2026

The credential worker used to open and read the file itself. A stuck open could
outlast BREAKER-3 and block the join at shutdown (TUNNEL-17). The runtime already
used background shutdown. It was the credential worker that the process awaited.

One separate thread now reads the file after start-up. Callers share a pending
read. They discard a late result before checking the current file. The 30 s
budget starts when the request enters the queue. It covers the file checks,
the read for the proof and the KDC exchanges. At shutdown the credential worker
stops waiting. The process never joins the file reader. A pipe at start-up
supplies a value once, so a login can use process substitution.

Review found that a blocking open can stay on an unnamed pipe after a rename.
It also found that spending all of L on a file check leaves no time for a TGS
exchange with a usable TGT. After start-up the proxy opens with `O_NONBLOCK`.
It waits for a complete value, including EOF on a pipe. I chose 500 ms per read
to leave time for the TGS and keep a local refusal within 1 s. The separate
reader still bounds waits on filesystems that ignore the flag.

In a run of the debug binary I replaced the file after start-up, before the
first login, with a pipe without a writer. Three concurrent GETs received
500 `proxy_configuration_error` at 0.503 s. I counted one file reader after
a fourth GET. With D = 2 s the process exited 1.318 s after SIGTERM.
In another run with D = 0 it exited 0.016 s after SIGTERM.

No new `unsafe`, FFI calls or C were needed. `O_NONBLOCK` and the test's
`ENXIO` are constants from libc.

In the socket test a held ticket served a GET while refresh was due. A GET
on a new connection after expiry received 500 `proxy_configuration_error`.
The login tests covered recovery by rename without a writer, using a due TGT
after a stalled read and after a challenge, and a pipe at start-up. A channel
test held one read across two deadlines and verified that the next check
discarded the old result.

The Rust checks passed. On v2.3.3 all 234 wire demands passed and none were
unmeasured. Native checks passed 17 demands. Only FEAT-AUTH-10 remained uncovered.

### Contract v2.3.5, 27 December 2026

The start was `4409e02`, with 34 failed cases and no checks for FEAT-RULE-68 and 69.
This was no optimisation round. The rules and the choices behind the code:

| Group | Change |
| --- | --- |
| HTTP-15 | Remove user information after checking its grammar |
| HTTP-17 | The request's limit of 1 MiB now also holds for each response head |
| HTTP-18 | An error ends the upload. After another answer the upload goes on |
| LIBRARY-6 | Compare the end of a new grant with the local clock |
| FEAT-RULE-68 | Current second, unused microsecond |
| FEAT-RULE-69 | No change to the behaviour, a test only |

The cost in lines, with the repairs after the review, and in time from the first edit:

| Group | Source lines | Test lines | Time |
| --- | ---: | ---: | --- |
| HTTP-15 | +42 −9 | +76 −1 | 5 minutes for the three HTTP groups |
| HTTP-17 | +20 −4 | +90 | |
| HTTP-18 | +252 −67 | +241 −8 | 4 more minutes for the repairs, with those of the clock |
| LIBRARY-6 | +20 −13 | +550 for the three groups | 4 minutes for the three groups |
| FEAT-RULE-68 | +132 −35 | | |
| FEAT-RULE-69 | 0 | | |

Reading the rules and the code first took 4 minutes. Waiting for the machine is not counted.

- **User information.** Only its place in the received head is kept, for the TRACE echo. The
  forwarded target comes from the parsed authority, so no other path has to remove anything.
- **Answers during an upload.** An error head stops the upload at once. After another answer the
  exchange waits for the upload and watches the server. The client may pause without a limit, as
  before the answer. The upload ends when the server refuses a write or takes nothing for R.
- **Drain.** An ordinary close waited 1 s for the client's end. It now waits for F when part of a
  request body can still arrive. A client that sent for 2 s after a 413 used to get a reset.
- **Clock.** The old high-water mark kept future times after a correction. The proxy now counts
  the microseconds used in each second of the current 256 s, which is 1 KiB for the process. Of
  each such block that the clock has left it keeps the highest count, some 8 bytes each and
  120,000 a year. If the clock returns to a block, each second there starts at that count. Each
  second begins at a random microsecond, so that two processes with one account do not meet at
  the same time. A test of random clock steps checks that no pair repeats.
- **Cost on the hot paths.** The exchange notes each write to the server under a lock that
  nobody else wants. An upload stores two flags for each read. An open tunnel keeps nothing new.
  No race was run.

`tests/contract.rs` plays the KDC over TCP with libk5crypto and reads the authenticators. It
also replaces `clock_gettime` for the Rust code in that process. No `unsafe`, FFI or C was added
to the proxy. Those of the test stay in that file.

The review by Astra found five faults in the code and six weak tests. Four faults are
repaired: a fast upload could hide the server's error, a pause of 5 s after the server's half-close
cut the upload, slow partial writes counted as none, and one crowded second used up its whole
block. The fifth is no fault in our reading: `http://user@host/%ZZ` is served because
`http://host/%ZZ` is, and HTTP-15 asks for the same treatment. One remark on a test stands. No
test sees a ticket that is stored inside the login without being lent, because no request can.

These planted faults made the port's tests fail:

| Fault | Caught by |
| --- | --- |
| Keep the highest time after the clock is corrected | `clock_steps` |
| Forget what was used before a step | `clock_steps` |
| Measure the cooldown on the system clock | `clock_steps` |
| Hold a service ticket whose key made no token | `unusable_service_key` |
| Do not count that failure | `unusable_service_key` |
| Do not compare the end of a grant, or allow the skew there | `an_expired_tgt_asks_for_no_service_ticket` |
| No limit on a response head | `a_response_head_over_the_limit_gets_502` |
| Go on with the upload after an error | `an_error_ends_the_upload_before_its_own_body_is_complete` |
| Cut the upload after an early 200 | `an_upload_outlives_a_complete_answer_that_is_no_error` |
| Always poll the upload first | `a_fast_upload_does_not_hide_the_error_that_ends_it` |
| Echo the user information | `user_information_is_removed_from_an_absolute_target_only` |

The gate ran on `b098de3`. All 587 cases passed, and so did all 242 wire demands. Native had 0
failed and 0 without a check. FEAT-AUTH-10 needs macOS and FEAT-RULE-67 does not apply. With
`-known none`, seeds 5309 and 77123 each gave 314 accepted tunnel and 116 accepted breaker
scenarios, with none rejected or undecided. The toolchain, format, lint and test checks passed.

### Contract v2.3.6, 27 December 2026

The start was `2e3bdcd`, with 7 of the 40 cases for HTTP-19 failed. This was no optimisation round.
Two checks refused an octet above 0x7F: httparse gives the target as UTF-8 text, and the proxy asked
for visible ASCII after that. The target is now a slice of the received head from the request line
to the next server.

- **Request line.** httparse has no setting for this. The proxy takes `method SP target SP version
  CRLF` apart itself, in 40 lines, and httparse still parses the fields. The log uses the same
  error texts as before.
- **What stays refused.** Control characters, space and DEL anywhere in the line, and an octet above
  0x7F in the method, the scheme, user information, the authority or a CONNECT target. A target
  with `#` still gets 400. HTTP-19 leaves that choice, and the clients in its trial that were tried
  with a fragment sent none.
- **Log lines.** None holds a path or query, so none had to change. A test reads the TRACE echo as
  octets.
- **Other design.** Hand httparse a copy of the line with the high octets replaced, then take the
  target from the original. That copies every such head and has two views of one line.

A throwaway program gave 60 million mutated heads to the old and the new parser. The new one refused
nothing that the old one took, and both wrote the same bytes to either route and to the echo. It
took 215,385 heads that the old one refused. Each has an octet above 0x7F in path or query and
passes the old parser once those octets are letters.

The parser itself now refuses an empty line before the request line. The reader has always removed
those, so nothing changes on the wire.

The review by Astra found no fault in the parser and one weak fuzz assertion, which let a path cut
at its start pass. It now compares the whole path and query. Astra did not assess request
smuggling, so that rests on the comparison above and on my own reading. A first fuzz run from an
empty corpus never got past the parser and proved nothing. Started from seven valid heads, the
target ran 42 million times without a crash. Of the 3,386 inputs it kept, 517 are complete heads
with an octet above 0x7F in path or query.

Ten planted faults, each caught by the port's tests:

| Fault | Caught by |
| --- | --- |
| Refuse octets above 0x7F, or what is not UTF-8 | `path_and_query_keep_their_octets`, `path_and_query_arrive_octet_for_octet` |
| Replace what is not UTF-8 towards the target, the upstream proxy or in the echo | the same two |
| Admit DEL, control characters, or any octet in the method | `octets_that_do_not_belong_in_a_request_line_are_refused` |
| Admit any two octets as the end of the line | the same. The first version of the test missed it. |
| Cut the target at `#` | the same, and `heads_that_two_parsers_could_read_differently_are_refused` |

The cost is +98 −54 source lines, +198 −1 test lines and +19 −1 in the fuzz target. Reading, the
change and its tests took 5 minutes from the merge to the first commit. The repairs after the review
and the planted faults took about 5 more. Waiting for the machine is not counted. No `unsafe`,
FFI, C or dependency was added.

**Hot path.** 2 million parses of one ordinary head took 0.70 to 0.88 s before and 0.68 to 0.75 s
after, in two runs each beside other work. That shows no slowdown and proves no gain. No
race was run. An open tunnel keeps nothing new.

Conform ran on `bcb6f54` with the development and the release build, the latter with all 627
cases passed. The later commits change tests and texts only. All 243 wire demands passed and none
were unmeasured. Native had 0 failed and 0 without a check. FEAT-AUTH-10 needs macOS and
FEAT-RULE-67 does not apply. With `-known none`, seeds 6151 and 90217 each gave 314 accepted
tunnel and 116 accepted breaker scenarios, with none rejected or undecided. The toolchain, format,
lint and test checks passed.

## Round two, part B, 28 December 2026

The reference is `2701969`. The lab's own race on the laptop judged every idea: six paired blocks on
one core, S1, S1max, S2, S3, S4 and S5, at 5545 requests and 1300 tunnels a second. 450 rows were valid
and 42 were repeated. S8 and the race on two cores were separate runs.

### What the profile of the reference said

Counts for one unit of work, from callgrind and a library that counts calls. Times on the shared
host are no evidence, so none are here.

| Scenario | Finding |
| --- | --- |
| S1max | 2.0 `recv` and 2.0 `send` for each request, so no call is left to save. 27,300 user instructions: field lookups, parsing and formatting |
| S1 | 1.94 `epoll_wait` for each request. Waking up dominates at a fixed rate |
| S2 | 161,000 user instructions for each tunnel, of which the token takes 90,000. Then wake-ups between two threads (4.0 `write`, 2.0 `futex`) and 11.9 `setsockopt`. All parsing and writing of CONNECT is about 7 % |
| S3 | 17,200 and 17,100 `splice` calls for each GiB, each of at most 64 KiB |
| S4 | 17,100 and 17,400 `splice` calls for each GiB, and nearly nothing else |
| S5 | About 6.9 kB of heap for each tunnel, mostly room for steps that never run at the same time |
| Start | About 430 M instructions, in which aws-lc collects entropy from CPU jitter |

### The ideas

The ratio is new over old with its 95 % interval, and before and after are medians.

| Technique | Compared with | Metric | Before | After | Ratio and interval | Counts | |
| --- | --- | --- | ---: | ---: | --- | --- | --- |
| Pipes of 256 KiB, at most 128, and a yield after 4 MiB | reference | S4 CPU s/GiB | 0.1144 | 0.0853 | 0.742 [0.721, 0.754] | `splice` per GiB 17,100 and 17,400 to 4,700 and 5,500 | kept |
| | | S3 CPU s/GiB, download | 0.1278 | 0.1022 | 0.801 [0.778, 0.823] | 17,200 and 17,100 to 4,800 and 4,600 | |
| | | S3 CPU s/GiB, upload | 0.1288 | 0.1043 | 0.807 [0.794, 0.817] | | |
| Less state for each open tunnel | reference | S5 memory, MiB | 11.47 | 7.39 | 0.649 [0.638, 0.661] | task of a tunnel 3,016 to 976 bytes | kept |
| The main thread is the only worker | reference | S1max requests/s | 103,200 | 111,400 | 1.081 [1.054, 1.093] | `write` per tunnel 4.0 to 1.0, `futex` 2.0 to 0.07 | kept |
| The accept loop runs on a worker | reference | S2 CPU ms/tunnel | 0.2113 | 0.2030 | 0.962 [0.902, 0.999] | `futex` per tunnel 2.0 to 0.06 | kept |
| | the same on two cores | S2 CPU ms/tunnel | 0.2622 | 0.2049 | 0.789 [0.746, 0.811] | | |
| Known field names compared by a bit, Date once a second (shared, Blood) | reference | S1max requests/s | 103,200 | 105,700 | 1.027 [1.014, 1.034] | instructions per request 27,300 to 24,200 | kept for the next row |
| Heads written without the formatter | the row above | S1max requests/s | 105,700 | 110,000 | 1.039 [1.020, 1.062] | 24,200 to 20,700, `malloc` 12.1 to 8.1 | kept |
| Tokens built from the fixed parts of the first (shared, Go) | reference | S2 CPU ms/tunnel | 0.2113 | 0.2002 | 0.946 [0.885, 0.968] | instructions per tunnel 161,000 to 104,000 | kept |
| Random bytes from the kernel | reference | S8 start-up, ms | 30.2 | 19.4 | 0.643 [0.629, 0.652] | 495 M instructions to 75 M | kept |
| Socket options set on the listener | less state | S2 CPU ms/tunnel | 0.2061 | 0.2055 | 0.990 [0.965, 1.028] | `setsockopt` per tunnel 11.9 to 4.0 | no gain, left out |

- **Known field names** gain less than 3 % alone. The next idea stands on them, and the two together gave
  1.067 for S1max, with the six blocks between 1.036 and 1.089.
- **One worker** showed no gain for S2: 0.936 [0.902, 1.033]. It counts for S1max only.
- **Other changes** whose interval excludes 1 stay below 3 %. The larger pipes and the field names
  cost 1.5 % of the memory in S5.
- **No p99** was conclusive.

### The combination against the reference

Six paired blocks on one core, on the laptop. The combination is `251a57e` and the reference is `2701969`. The
repair for refused uploads, the pipes of 512 KiB and the lab's newer branch came after this race.

| Metric | Reference | Combination | Ratio and interval |
| --- | ---: | ---: | --- |
| S1max requests/s | 102,900 | 119,700 | 1.166 [1.139, 1.175] |
| S1 CPU s per 1,000 | 0.0510 | 0.0447 | 0.899 [0.851, 1.012], not shown |
| S2 CPU ms/tunnel | 0.2182 | 0.1913 | 0.885 [0.845, 0.937] |
| S2 p50, ms | 0.435 | 0.426 | 0.974 [0.958, 0.998] |
| S2 p99, ms | 1.393 | 0.782 | 0.650 [0.439, 0.995] |
| S3 CPU s/GiB, download | 0.1307 | 0.1023 | 0.776 [0.764, 0.809] |
| S3 CPU s/GiB, upload | 0.1303 | 0.1020 | 0.783 [0.760, 0.817] |
| S4 CPU s/GiB | 0.1153 | 0.0873 | 0.757 [0.743, 0.765] |
| S4 GiB/s | 8.56 | 11.26 | 1.313 [1.302, 1.341] |
| S5 memory, MiB | 11.58 | 7.11 | 0.616 [0.611, 0.619] |
| S8 start-up, ms | 30.2 | 19.1 | 0.633 [0.624, 0.640] |

Pipes of 512 KiB, at most 64 of them, then ran in the same race as `eda75a3` against `251a57e`:

| Metric | 256 KiB | 512 KiB | Ratio and interval |
| --- | ---: | ---: | --- |
| S4 CPU s/GiB | 0.0873 | 0.0823 | 0.942 [0.929, 0.962] |
| S4 GiB/s | 11.26 | 11.94 | 1.059 [1.040, 1.076] |
| S3 CPU s/GiB, download | 0.1023 | 0.0981 | 0.950 [0.930, 0.999] |
| S3 CPU s/GiB, upload | 0.1020 | 0.1017 | 0.989, not shown |
| S5 memory, MiB | 7.11 | 7.19 | 1.010 [1.000, 1.013], not shown |

The other metrics did not change, so the change was kept.

### How the ideas fit together

The merge had two small conflicts, and both sides of each were kept. No idea had to change for another.
With one worker the main thread is that worker, so moving the accept loop to a worker does nothing
there. With more workers it takes the main thread out of each new connection. So both stay, each for its case.

### What the other ideas needed

- **Pipes.** Linux gives the pipes of a user 64 MiB together and makes new ones tiny above that. So
  only 64 pipes of the process are large (128 while they held 256 KiB). An atomic counter limits them, and dropping a pipe gives its place back.
- **Tokens.** libkrb5 makes the first token of each ticket. The port takes it apart, decrypts
  its authenticator once and keeps the fixed parts. Later tokens get a new time, subkey, sequence number and
  confounder. Every encryption type of the library works, as `krb5_k_encrypt` does the work. If anything
  has another form than expected, libkrb5 makes that token too.
- **State.** A compile-time size test guards the future of a session at 640 bytes.

### `unsafe`, C and lines of part B

Eleven new `unsafe` blocks outside tests. Nine in `auth/krb5.rs` call libkrb5 and libk5crypto to make a
key object, a subkey and random octets, to encrypt and decrypt with the key, and to free
both, and read the bytes of the subkey. One is `getrandom`, and one is `fcntl(F_SETPIPE_SZ)`. Eight C functions are newly declared and
`libk5crypto`, which libkrb5 always loads, is linked directly. No C source and no dependency was added.

| Idea | Lines, all files |
| --- | --- |
| Pipes of 256 KiB | +118 -6 |
| Less state | +123 -105 |
| Known field names | +306 -88 |
| Heads without the formatter | +164 -33 |
| Tokens from fixed parts | +576 -13 |
| Random bytes from the kernel | +56 -16 |
| Accept on a worker | +8 -4 |
| One worker | +30 -5 |

### A fault found beside the ideas

A tunnel could be granted shortly after its setup limit. tokio's timeout asks the work before the clock, so
a task that got its turn late took an agreement that came too late. The clock now has the last word. A
test blocks the only thread past the limit and failed before the change. Three other cases needed no
change and have tests now: clocks beside tunnels that are always busy, a server that takes the request
slowly, and the end of a TLS 1.2 upstream behind unread data.

### Review

Astra reviewed the combination before the pull request, reproduced two faults and named a third from
the code. All three are repaired, with tests.

- **Exit after the drain limit.** The join of the credential thread used tokio's threads for blocking work.
  With 512 name lookups hanging there, a stop took 3.2 s and not 35 ms. The idea with one worker had brought
  this in. The join has a thread of its own now.
- **The wrong limit named.** The repair of the setup limit above hid a response limit that had passed
  earlier. Now the earlier one counts.
- **A setup limit that moved.** It was turned into a duration and back before a connection attempt. This was
  older than this round. It is a fixed moment now.

The review found no fault in the pipes, the tokens or the handling of heads. It did not check every encryption
type and was no security assessment.

### A refused upload whose end nobody announced

The review of the Go release found a deadlock, and this port had it too. A server refuses an upload with a 4xx
or 5xx, sends part of the body, and reads the request to its end before it sends the rest. The proxy stopped the
upload but never said so. Both sides waited until R, or for ever with `-response-timeout 0`.

- The test came first and failed. It covers a direct target, a plain upstream, and TLS 1.2 and 1.3. The client
  stalls after 8 KiB of 16 MiB, or it sends without pause.
- The first repair ended the proxy's side as soon as the upload stopped. It was dropped before it was committed.
  Some servers throw away the rest of their answer at that end, so it would have cost answers that arrive whole
  without any repair.
- The proxy now ends its side when the answer has paused for 5 s, or for half of R if that is shorter. Only time
  spent waiting for the server counts, not the time that a slow client needs. A second test has a server that
  answers in parts and gives up at an early end.
- The same holds when a client breaks off its upload after the answer has begun. That case had the same gap.
- An answer that only the end of the connection ends gets no early end. A server that drops the rest would leave
  a cut text that looks complete. Such an exchange waits for R, as before the repair.
- With TLS, `close_notify` went out if that needed no waiting. Otherwise only the transport ended. Round three
  changed that.
- TLS 1.2 lets a peer drop what it still had to send when it gets `close_notify` (RFC 5246 §7.2.1). A tunnel
  therefore keeps quiet there. Here the alert goes out all the same, because the answer has already paused.
- With TLS the pause counts whole records, as R does. A record that takes longer than the pause to arrive looks
  like silence.

### Answers to the shared ideas

| Idea | Answer | Evidence |
| --- | --- | --- |
| One buffer and one write for a response (Go) | had it | 2.0 `send` for each request |
| Plain messages without the general parser (Go) | had it | no general HTTP library is used |
| Fields as offsets (Rust) | had it | round one, idea 8 |
| Bits for known fields, token table, Date (Blood) | adopted | race above |
| Silent connections stay in epoll (Blood) | had it | 0.004 `epoll_ctl` for each request |
| Splice (all three) | had it | round one, ideas 4 and 7 |
| No buffer for an idle tunnel (all three) | had it | round one, idea 2 |
| Token from fixed parts (Go) | adopted | race above |
| AP-REQ from libkrb5 with own framing (Rust, Blood) | had it | round one, idea 3 |
| Plain CONNECT and 200 without the general parser (Go) | not practical | there is no general parser to go around |
| Token on the serving thread or in the event loop (Rust, Blood) | had it | round one, idea 5 |
| A runtime for each thread (Rust) | tried in round one | memory in S5. Its form for one core is adopted above |
| New connections to the loop with the fewest (Blood) | not practical | tokio moves tasks between threads itself |
| No Multipath TCP (Go) | had it | strace shows plain TCP sockets |
| Fat link-time optimisation, one unit (Rust) | had it | round one, idea 1 |
| Level 3 and thin link-time optimisation (Blood) | had it | level 3 with fat optimisation |
| Profile-guided build (Go) | not adopted | a trial on the combination saved 1.7 % of the instructions of S1max. It needs a committed profile and a flag in the lab's build line |

## Round three, 28 December 2026

The reference is `919381f`, the program of round two.

### Repairs before the ideas

- **A TLS record that a stop cut in half.** The proxy now finishes it, then sends `close_notify` and FIN. An
  OpenSSL server cannot go on after a broken record. The transport no longer ends by itself: a server that
  does not read cannot see that end either, and as soon as it reads, the record can be finished.
  tokio's `split` is back, since the lock of its own served only the other way.
- **A cut in the middle of a step.** A tunnel in Rust has no deadline for each read. One future waits for the cut
  beside the whole session, so a cut wakes the session whenever it comes. A test cuts from within a read of the relay
  that then never wakes, and the tunnel ends.
- **The limit of a tunnel setup with a controlled clock.** Two setups share the timers of one thread. The
  second begins later and has the earlier limit. Each gets 504 if the 200 arrives together with its limit, and the
  tunnel if the 200 arrives 1 ms earlier.

### Installing clang

The contestants' machines got clang 20 in this round. The build of this port calls `cc`, which is GCC 13. A build
from an empty target folder after the installation has the same `.text`, `.rodata`, `.data.rel.ro` and `.eh_frame`
as one from before it.

### What the profile of the reference said this time

- **S1max.** 21,200 user instructions for each request. Heads take about a quarter: one pass finds the end, one
  counts lines, httparse reads twice, one notes the fields. Timers, the wait for shutdown and the two-way
  exchange take about as much, for requests that mostly have no body.
- **S5.** An open tunnel has 2.5 KiB of heap in nine pieces. The largest is its task with 1,152 bytes, which has
  room for steps that a tunnel never takes again.
- **S3.** The first 32 KiB of each body were copied, and left in three writes, before splicing began.

### Own ideas

Six of eight. The lab raced each one alone against `60e7255`, the program of round two, with six blocks on one core.
Idea 1 ran on two cores. Idea 6 ran against all others but the profile. Ratios are new over old with their 95 % interval.
Lines count `src` only, and hours run from the start of the round to the commit, as the ideas were built side by side.

| # | Idea | Metric | Race | Hours | Lines | |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | A runtime for each thread. A connection stays on one | S1 CPU | 1.021 [0.969, 1.070] | 0.3 | +146 −23 | dropped |
| | | S2 CPU | 0.989 [0.975, 1.003] | | | |
| | | S4 CPU | 1.007 | | | |
| 2 | One lazy timer for a connection, and no two-way exchange without a body | S1max | 1.051 [1.031, 1.077] | 0.5 | +257 −45 | kept |
| 3 | One pass that finds the lines of a usual head | S1max | 1.034 [1.007, 1.057] | 0.5 | +263 −10 | kept |
| 4 | A small task of its own for each tunnel | S5 memory | 0.959 [0.949, 0.985] | 1.7 | +85 −71 | kept |
| 5 | The start of a body leaves with the head, and splicing begins at once | S3 download CPU | 0.889 [0.864, 0.932] | 1.7 | +29 −7 | kept |
| 6 | Quiet tunnels rest in a table, and the memory of a burst goes back | S5 memory | 0.713 [0.697, 0.720] | 2.2 | +700 −50 | kept |
| shared | Pipes of 1 MiB (Go) | S4 CPU | 0.947 [0.934, 0.965] | 0.3 | +4 −3 | kept |
| shared | Profile-guided build (Blood) | S1max, against all others | 1.039 [1.018, 1.059] | 2.5 | build | kept |
| shared | No separate ACK (`TCP_QUICKACK`) | S2 CPU | 0.981 [0.955, 1.058] | 1.7 | +65 −18 | kept for another reason, see below |

All of it together, still with idea 1, against `60e7255`:

| Metric | One core | Two cores |
| --- | --- | --- |
| S1max requests/s | 1.141 [1.105, 1.165], 117,600 to 134,400 | |
| S1 CPU | 0.945 [0.929, 0.991] | 0.925 [0.888, 0.958] |
| S2 CPU | 0.935 [0.902, 1.014] | 0.943 [0.930, 1.004] |
| S3 CPU, download | 0.866 [0.845, 0.895] | |
| S3 CPU, upload | 0.987 [0.966, 1.053] | |
| S4 CPU | 0.945 [0.919, 0.987] | 0.982 [0.978, 0.991] |
| S5 memory, MiB | 0.682 [0.666, 0.690], 7.14 to 4.85 | |

- **Worse in the race.** S2 p99 on two cores was 1.181 [1.008, 2.295]. Without the profile, S3 upload CPU was 1.048
  [1.021, 1.086] and S1 p99 1.278 [1.049, 3.024]. With it they were 0.987 and 1.056 [0.944, 1.366].
- **The last two ideas** stay unused. Four fifths of the time of S1max are in the kernel, with 2 `recv`, 2 `send` and
  4 segments for a request, and no ACK of its own. No idea left promises 5 % of a headline metric.
- **Together** S1max takes 17,500 user instructions for each request instead of 20,900, and 15,400 with the
  profile-guided build.
- **How idea 6 works.** After 500 ms without a byte a tunnel gives up its task, its timer and its two
  registrations with tokio. Its entry has 224 bytes at most. One poll instance watches the sockets of
  all resting tunnels, and the first event starts the tunnel again. The idle limit still counts from the last
  byte. A tunnel over TLS does not rest, because its state is in the program.
- **What idea 6 costs.** A rest and a new start take about ten system calls. The worst case is a tunnel that sends
  one byte every 600 ms. With 400 of them a message took 10 to 30 µs more processor time in most runs, on a busy
  machine.
- **S5 and the 500 ms.** S5 reads the memory after 1 s without a byte, so it sees tunnels at rest. A tunnel
  that is quiet for a shorter time needs as much memory as with idea 4.
- **Table instead of blocks.** The first version of idea 6 saved nothing. Each resting tunnel had kept a block of 20 bytes
  for its name, in the middle of a page. Now short names are part of the entry, and the free pages can go back.

### States and clocks of a resting tunnel

A tunnel rests only if it is open in both directions, holds nothing and has no write that waits. So these clocks
never run at rest: the write clocks of TUNNEL-16, the final drain F, and the 25 ms look at a blocked side's
connection. Two clocks do run: the idle limit T and the stop limit D.

| At rest comes | What happens | Rule | Test |
| --- | --- | --- | --- |
| a byte from either side | it runs again and passes the byte on | TUNNEL-12 | `a_quiet_tunnel_rests_until_a_byte_comes_from_either_side` |
| the end of one side | it runs, passes the end on, and does not rest again | TUNNEL-14 | the same test |
| the ends of both sides | it runs and finishes | TUNNEL-14 | `two_ends_at_rest_finish_the_tunnel` |
| the end of one side, then nothing | T still counts from the last byte | TUNNEL-16 | `an_end_at_rest_does_not_move_the_idle_limit` |
| an abort of one side | the poll instance reports it. It runs, and resets the other side | TUNNEL-15 | `a_reset_ends_a_tunnel_that_rests` |
| T | it runs, finds the limit reached, and ends as always | TUNNEL-16 | `the_idle_limit_counts_from_the_last_byte_also_at_rest` |
| a byte just before T, on a busy thread | the table asks for events before it applies T. The tunnel waits until tokio has seen the event | TUNNEL-16 | `a_byte_before_the_idle_limit_counts_although_it_is_seen_late`, and `a_waiting_byte_counts_...` on one and on three threads |
| the signal to stop | nothing. The entry counts as an open connection, and the process waits for it | TUNNEL-17 | conform and traces of the hasty variant |
| D | the table closes. Every entry is reset and writes its line | TUNNEL-17, 20 | `a_cut_resets_tunnels_that_rest` |
| D while it comes to rest | the closed table gives it back, and the cut ends it | TUNNEL-17 | `a_cut_resets_tunnels_that_rest` |
| a client above K | the entry keeps its place | TUNNEL-19 | conform of the hasty variant |

- **A fault that this table found.** A tunnel that started again looked at its clock before tokio had looked
  at its sockets. If the thread was busy when T ended, a byte that had arrived before T did not count, and the
  tunnel was reset. The byte now counts. Each half of the change has a test that fails
  without it.
- **The hasty variant** is this program with 1 ms in place of 500 ms. Nearly every pause of a tunnel becomes a
  rest there. It passed conform with one and with two workers, the tunnel traces with seeds 18269 and 90533, and the
  breaker traces with seed 50321.

### Why idea 1 is gone

- **No gain.** On two cores nothing moved in the race.
- **Memory.** Each thread had its own runtime, table and heap. After some tunnels on every thread the program had
  this much private memory. The lab uses one or two workers, so its races don't show it.

| Threads | Round two, KiB | With idea 1, KiB | Descriptors, round two | Descriptors with idea 1 |
| --- | --- | --- | --- | --- |
| 1 | 644 | 632 | 10 | 12 |
| 2 | 764 | 776 | 10 | 18 |
| 8 | 936 | 1,728 | 10 | 54 |
| 64 | 1,988 | 10,648 | 10 | 390 |

- **A trap for a next trial.** tokio gives every runtime a copy of its socket for signals. When threads started with
  the first connections, the tunnel traces took these sockets for a leak (TUNNEL-18). Threads have to start before the
  program listens. Conform runs with one or two workers and could not see it.

### No separate ACK for a connection to the upstream

This moved no metric, but it avoids a fault of Linux. If the last ACK of the handshake and the first data arrive
together and two processors handle them, the kernel can reset the new connection. The client then gets a 502
although no program did anything wrong. Now the first data carries the ACK.
Without any proxy, over a loopback with a delay of 100 µs, 7 of 3.88 million connections were reset with the separate
ACK, and none of 3.84 million without it (kernel 6.8, 12 connections at a time, both at the same time).
The option goes only to connections where this proxy speaks first: to the upstream and to a KDC. A direct tunnel
may lead to a server that speaks first, and that server would wait for the ACK.

### The review

Astra read the whole diff once, and reproduced three faults. All came with this round.

| Fault | Rule | Repair |
| --- | --- | --- |
| A tunnel has a task of its own since idea 4. If D ended before its first step, both sides got a clean end instead of a reset | TUNNEL-17 | The reset is armed at the agreement |
| T counted from that first step, and again from the head of the 2xx | TUNNEL-16 | T counts from the agreement, and the head is no progress |
| After a drain without a cut, the poll instance of the table stayed open. The program ends then, so only a second server in one process would notice | TUNNEL-18 | The end of a drain closes the table too |

Astra also saw behaviour older than this round. With `-response-timeout 0`, a client that aborts an ordinary GET leaves
the exchange waiting for a silent upstream. No rule covers that case, so it stays as it is.

### Checks of the last build

- `lab check` and `lab native` pass, native in password mode. `lab conform` passes with one and with two workers.
- Tunnel and breaker traces with seeds 50321 and 71993 are accepted, 314 and 116 scenarios each.
- One block of S5 on the development machine: 7.16 MiB before the round and 4.64 now.
- The race above still had idea 1 in it, and not yet the repairs of the review. The acceptance race measures this build.

### TLS records are no progress of a tunnel

The gate found this one, with `-seed 11921 -only 126` of the tunnel traces, over TLS 1.3. The upstream ended its side
after 3 s, and that set the idle clock back. TUNNEL-16 counts only bytes of the tunnel. The proxy counted below
TLS, so the 24 octets of `close_notify` were traffic. The build of round two is rejected too.

- Now only plaintext sets the clock back: what comes out of TLS, and what TCP takes while tunnel bytes are on their way.
  The clock of a blocked write still follows TCP.
- A TLS record can take longer than the limit to arrive, and only a whole one can be decrypted. So the parts count
  while the record is unfinished. If it turns out to hold no tunnel bytes, they never counted. The proxy reads
  only the length in the header of each record for that.
- What the proxy sends is the same. Its own `close_notify` goes out after the tunnel bytes, and is no progress.
- Tests cover an end from either side, a session ticket that comes late, a key update, and an end that arrives in two
  parts, all with TLS 1.3. Each failed before.
- TLS 1.2 did not show the fault for an end. The proxy sends no `close_notify` when the client ends, and one from the
  upstream ends the whole tunnel at once. A test holds the first. Records are followed there in the same way.
- All checks of the last build were repeated after this repair and with a new profile, now with the trace seeds 11921
  and 60417. All pass, and scenario 126 is accepted five times out of five.

### A trace that is rejected without a fault

`-seed 41117 -only 86` of the tunnel traces is rejected in about half of its runs, with TUNNEL-16. The program of
round two is rejected too. Bytes come with the CONNECT there, and the tunnel opens 5 s later. The judge counts the
silence from those bytes, but the rule says that the idle clock starts at the commit. The proxy is right, so
nothing changes here.

### The profile-guided build

- The first profile of this round had no effect. rustc finds the counts of a function by its symbol, and a
  symbol holds a hash of the features and settings of its crate. The counting build had no debug information and the
  other one had. The compiler says nothing about that. The trial in round two may have had the same fault.
- `profile.sh` makes the profile and then compares the crate names in the profile and in the program.
  `profile.sh check` only compares.
- The load has no TLS. `llvm-profdata merge -sparse` leaves functions without counts out, so the compiler treats them as
  usual ones and not as cold ones. A relay over TLS took as much processor time as before, with 2 GiB at a time
  and with 60,000 short messages.

### Dependencies, `unsafe` and C

`mio` is now a direct dependency, in the version that tokio uses, so nothing new is built. There are two more
`unsafe` blocks: the registration of the poll instance with tokio, and `malloc_trim` of glibc.

### Answers to the shared ideas of round two

| Idea | Answer | Evidence |
| --- | --- | --- |
| Direct system calls that cannot block (Go) | had it | tokio calls `recv` and `send` itself, 2.0 of each for a request |
| Everything on the main thread (Rust) | had it | round two |
| Profile-guided build (Blood) | adopted | S1max 1.039, with 12 % fewer user instructions |
| Fewer passes over a head (Blood) | adopted | idea 3 |
| Heads without the formatter, fields as bits (Rust) | had it | round two |
| Plain heads with fewer steps (Go) | had it | lines that follow each other go out in one copy since round one |
| Pipes of 256 and 512 KiB (Rust, Blood) | had it | round two |
| Pipes of 1 MiB (Go) | adopted | S4 CPU 0.947 |
| 16 KiB with the first read (Blood) | had it | every read of a head or a body asks for 16 KiB |
| All open tunnels in one event loop (Go) | had it with one worker | a tunnel is one task of that loop |
| Only the descriptors of an open tunnel (Go) | adopted | idea 6 |
| Return the memory of a burst (Go) | adopted | `malloc_trim` after many tunnels came to rest |
| State only while a step runs (Rust, Blood) | had it, extended | idea 4 |
| Tunnel setup with fewer allocations and inherited options (Go) | had it, tried | options on the listener gained nothing in round two |
| Tokens from fixed parts, made in the event loop (Rust, Blood) | had it | round two |
| Accept on a worker (Rust) | had it | round two |
| `accept4`, and a first read right after it (Blood) | had it, not tried | tokio uses `accept4`. The read gained nothing for Blood |
| Random bytes from the kernel (Rust) | had it | round two |
| The loop with the fewest connections (Blood) | tried, dropped | part of idea 1 |
| A runtime for each thread (Rust, open since round one) | tried, dropped | idea 1 |
| No separate ACK for a new connection (`TCP_QUICKACK`) | adopted for the upstream and the KDC | it avoids a reset by the kernel. 8 segments for a short connection instead of 10. A direct connection keeps the ACK, since its server may speak first |

## Round four, 28 December 2026

The reference is `b467648`, the program of round three. The commits of the ideas are on branches of their own.

### What the counts of the reference said

| Scenario | Finding |
| --- | --- |
| S1max | 1.97 `recv`, 1.97 `send` and 0.04 `epoll_wait` for each request. 15,500 user instructions in many places. A gain of 5 % needs about a quarter of them, and no idea promises that |
| S2, two cores | 2.9 wake-ups of a thread for each tunnel, and none on one core. Each comes from a timer that would ring before all others |
| S3, upload | 4.0 `recv`, 3.0 `send` and 32 KiB copied for each MiB, where a download copies 17 KiB |
| S4, two cores | One worker takes 0.077 CPU seconds for each GiB and two take 0.118. But one needs about 5.0 s for the bytes and two 4.2 s. That is a trade, so nothing changes |
| S5, the echo | 8.0 `epoll_ctl` and three allocations for each message to a tunnel at rest, beside 2 `recv` and 2 `send` |

### Own ideas

Three of eight, and two of them stay. The counts are from the development machine, and the races further down are the lab's.

| # | Idea | Metric | Count before | Count after |
| --- | --- | --- | --- | --- |
| 1 | The table passes messages on | echo of S5 | 8.0 `epoll_ctl` for each echo | none |
| 2 | A timer that rings before all limits (dropped) | S2 CPU, two cores | 2.9 wake-ups for each tunnel | 0.7 |
| 3 | An upload splices at once | S3 upload CPU | 4.0 `recv`, 3.0 `send`, 32 KiB copied for each upload | 3.0, 2.0 and 16 KiB |

- **The table passes messages on.** A tunnel at rest gets no task for a message. The table reads it and writes it to the
  other side. The tunnel starts for an end, an error, a write that blocks, more than 64 KiB at once, or
  more than 8 messages without a pause of 500 ms. A read hears of a reset only once, so the tunnel takes such an error
  along, and also the bytes that did not go out. The table takes 64 events at a time, and then the other
  tasks of its thread get their turn.
- **A fault on the way there.** At first the table asked for more events before it looked at the clocks. With 600 busy
  tunnels and little processor time its queue was never empty, and a silent tunnel outlived T. Conform found it
  (rule-promise-tunnel-16-busy). Now the table looks at the limits after each batch. When a limit has ended, it asks
  the two sockets of that tunnel first, so a byte that came in time still counts.
- **What idea 1 costs.** On one core the median echo of 1,600 tunnels fell from about 20 to 14 ms. On two cores it rose from
  about 9 to 13 ms, because one thread passes everything on, with about a fifth less processor time for the
  whole run. The memory of the control group did not change.
- **A timer that rings before all limits, dropped.** tokio wakes the thread that waits for events when a new timer would
  ring before all others. One timer that rang every 200 ms while connections arrived spared that. The count fell to
  a quarter, but the lab saw no less processor time, and the p99 of S2 on two cores rose.
- **An upload splices at once.** Round three began to splice only if the first read was nearly full. A client
  that sends the head with a small part of the body did not meet that. Now the first wait for more of a
  body splices if at least 16 KiB are missing. If little comes, the rest is copied as before.

### What the lab's race said

New against reference on the laptop, with 95 % intervals. The versions are those before the review below. The first
race had 6 blocks.

| Version | Metric | Result |
| --- | --- | --- |
| Uploads alone | S3 upload CPU | 0.946 [0.902, 0.960], 0.0981 to 0.0914 s for each GiB |
| | S3 upload rate | 1.056 |
| Timer alone | S2 CPU, two cores | 0.976 [0.924, 1.052] |
| Table alone | S5 CPU of the whole run | 0.147 to 0.121 s on one core, 0.198 to 0.154 s on two |
| | S5 median echo, one core | 0.795 [0.609, 1.043] |
| | S5 median echo, two cores | 1.359 [0.938, 2.089], 14.4 to 19.5 ms |
| | S5 control group | 1.013 on one core and on two, both intervals include 1 |
| All three | S3 upload CPU | 0.952 [0.916, 0.979] |
| | S2 CPU, two cores | 0.917 [0.874, 0.995] |
| | S1, S1max, S2 on one core, S3 download, S4 | 0.999 to 1.028, every interval includes 1 |

The uploads alone showed 0.946 [0.925, 1.119] in S2 on two cores, which they cannot touch. So the lab repeated
S2 and S3 with 14 blocks.

| Version | S2 CPU, two cores | S2 p99, two cores | S3 upload CPU |
| --- | --- | --- | --- |
| Timer alone | 1.032 [0.961, 1.106] | 1.345 [0.957, 1.925] | 0.999 [0.991, 1.029] |
| Uploads alone | 1.005 [0.979, 1.011] | 1.029 | 0.916 [0.907, 0.926] |
| All three | 0.986 [0.978, 1.012] | 1.146 [1.070, 9.330] | 0.940 [0.904, 0.958] |

So the uploads and the table stay, and the timer goes.

In the acceptance race of 12 blocks S3 upload CPU was 0.929 [0.916, 0.952], 97.6 to 91.2 ms for each GiB. Two p99 figures
had wide intervals after 24 blocks: S1 on one core 1.068 [0.922, 1.477], and S2 on two cores 0.944 [0.616, 1.589].

### What the review found

A review of the round's code found five faults, all in how the table and a started tunnel work together. Each one has a
test that failed before.

| Fault | Rule | Now |
| --- | --- | --- |
| A read ends at an urgent mark. The table took the short read for the last byte, and what was behind the mark waited for the next message | TUNNEL-12 | The table also watches for the mark, and the tunnel starts |
| A client's end and a reply came before T, but the thread was late. The tunnel started for the end, saw its limit and dropped the reply | TUNNEL-16 | A tunnel that starts reads both sockets before it looks at its clock |
| Between two batches the table passed a byte on although D was over | TUNNEL-17 | It looks for the cut before each batch |
| The clock of a blocked write began when the task ran, and not when the table met it | TUNNEL-16 | It begins at once |
| A reset that the table had read became `shutdown` in the record if D came before the task ran | TUNNEL-20 | The reason is set with the error |

One thing was there before this round, and is unchanged. If the thread is late, the proxy cannot know when a waiting
byte came. It then counts, also if it came just after T.

### An older fault: urgent marks in a running tunnel

**Cause.** A read ends at a TCP urgent mark, although more bytes have arrived behind it. tokio takes a short read for the
last byte: `poll_read` of its sockets clears the readiness and waits for the next event of an edge-triggered epoll.
Nothing comes, so the bytes stayed in the socket, against TUNNEL-12. A plain tunnel found them when it came to rest
after 500 ms. A tunnel through a TLS upstream never rests, and lost them at T. The case `rule-tunnel-12-urgent` of
the lab failed in all six tunnels.

**Repair.** The reads of a tunnel are now the proxy's own (`src/receive.rs`), below TLS too. Linux tells with each read how
much is left (`TCP_INQ`), and tokio is only asked to wait if that is nothing. Four things follow from it:

- The first read of a tunnel does not wait for an event, because an earlier read may have ended at a mark. So a
  tunnel that starts from the table sees at once what is there, and its old wait of up to 10 ms for tokio is gone.
- While a signal is pending, Linux answers a read at a mark as if the socket were empty. So a read that expected bytes
  and got none is made once more.
- `splice` never gets past a mark. When it finds nothing, the proxy asks whether it stands at one (`SIOCATMARK`), and
  then copies.
- Heads and bodies outside a tunnel are read as before.

**Cost.** No further system call for a message, and about 100 ns for each read. In S2 a tunnel makes four short calls more: a
`setsockopt` and an early `recv` for each socket. In S3 and S4 one short `ioctl` follows each splice that finds nothing.

The lab saw more than that in 12 blocks: S2 CPU on two cores 1.047 [1.004, 1.073], 0.199 to 0.207 ms, and on one core
1.027 [0.991, 1.061]. All other headline metrics stayed within 2.5 %. Round five looks for the cause.

**What the counts caught.** The first version could read without an event and then had to splice, which waits for one. So
it went back to copying after each short burst, and S4 copied 78 instead of 7 MiB in a run. Now a read without an
event is too small to begin a splice, and it waits when the task has used up its turn.

**Other ways.** tokio fixes the events of a socket when it registers it, and an urgent mark is not among them. A
registration of our own with `EPOLLPRI` would need a second epoll or a second descriptor for each running tunnel.

### Ideas without code

- **One table for each worker.** One table passes on the echoes of all tunnels at rest, so on two cores they wait for one
  thread, and the median echo rose. With one table for each worker, at most four, each new tunnel at rest would
  go to the next table and stay there. Each tunnel would still have one owner, so no lock and no `unsafe`
  would be new. It takes about 40 lines, two descriptors and 1 to 2 KiB for each further table. All tables
  would open with the first tunnel at rest, because descriptors that come late look like a leak. It stays
  on paper: the median echo is a diagnostic figure, and the idea needs code, all checks and a race of its own.
  Two shorter ways are worse. If two threads share the events of one table, two events of one tunnel can
  meet, and one gets lost. If a full table starts its tunnels as tasks, the processor time comes back
  just when there is much to do.
- **Functions in the order of their use.** 2,504 of 4,800 KiB in S5 are mapped pages of the program, and 1,136 KiB of
  them are used after the start. The order would lower the PSS, but the pages stay in the page cache.
  S5 is judged by the control group, so the idea was left out.

### Answers to the shared ideas of round three

| Idea | Answer | Evidence |
| --- | --- | --- |
| The four ideas for requests that Rust brought | had them | round three |
| The poller reports changes and not states (Blood) | had it | tokio registers every socket with `EPOLLET` |
| A busy loop finishes requests in groups of 16 (Blood) | not practical | tokio decides which task runs next. It gained nothing for Blood |
| Keep only spare buffers that take a whole read (Blood) | had it, in another form | an idle connection has no buffer, and a read asks for 16 KiB |
| Look at the next connections before their turn (Blood) | not practical | the same reason as for groups |
| The start of a body leaves with the head (Rust) | extended | idea 3 of this round, for uploads |
| Pipes of 1 MiB | had it | round three |
| Rest in a table, and a small task for each tunnel (Rust) | extended | idea 1 of this round |
| Random bytes without waking a watcher thread (Go) | had it | `getrandom`, and there is no such thread |
| Give up the pages of the program file after a burst (Go) | not adopted | they only move to the page cache |
| One processor while it is enough (Go) | not practical | tokio cannot tie a task to a worker. For bulk data it would cost time, see S4 above |
| Half the record of an open tunnel (Go) | had it | 224 bytes at rest |
| Tunnels in the event loop, from the accept on (Go) | had it | round one |
| Closing log lines in one place (Go) | not adopted | 1.0 `write` for each tunnel in S2, of about 170 µs of work |
| Tokens from fixed parts | had it | round two |
| Fewer system calls for the start and end of a tunnel (Blood) | tried in round two | `setsockopt` from 11.9 to 4.0 gave 0.990 |
| The last ACK leaves with the first data | had it | round three |

## Round five, 29 December 2026

The reference is `2b23a5e`, the program of round four with the repair of the urgent marks.

### What can still be won, before any code

A race of whole runs on the development machine varies by more than the effects of interest. So a driver now loads
two programs on the same core in turns of 100 ms and reads the processor time of each. That gives about 1.5 %
in 15 seconds.

**S1max.** Two toys forward the bytes of a request and look at nothing. They mark the floor.

| Program | CPU for each request, against the reference | User time |
| --- | --- | --- |
| Reference | 1.000, 10.6 to 10.9 us | 16 % |
| Toy on epoll | 0.850 [0.829, 0.864] and 0.842 [0.826, 0.858] | 2 % |
| Toy on tokio | 0.875 [0.852, 0.885] | 5 % |
| Toy on io_uring, one `enter` for each batch | 0.855 [0.832, 0.880] | 0.4 % |

- tokio costs 2 to 3 %. An event loop without it, as in Go, can win no more than that here.
- io_uring wins nothing. The time is in the TCP stack, on both sides of the loopback. The kernel sends 4.0 segments
  for each request with every program, so no separate ACK is left to save.
- The rest of the gap, about 12 %, is this program's own 15,600 instructions for each request.

S7 is the same load on up to 512 connections. There the gap is wider, because the memory of one connection has left the
cache before its next request comes: the toy on epoll needs 0.731 [0.705, 0.770] of the reference, and the toy on tokio
0.777 [0.722, 0.820].

**S8.** The first answer of a new process takes 8.7 ms here. 2.4 ms of that is one call that makes the key of the
password: 4096 rounds of SHA-1 in plain C in `libk5crypto`. OpenSSL needs 1.4 ms for the same with the
instructions of the processor. For the newer types with SHA-2 it is 31 and 39 ms against 7 and 14.

**S2.** A tunnel costs 68 us here, and the repair added 2.0 us to it, 1.028 [1.013, 1.038]. On two cores it was 1.024
[1.007, 1.038].

| # | Idea | Metric | Why it can give 5 % |
| --- | --- | --- | --- |
| 1 | A short way for a plain request that differs from the one before only in its path | S1max, S7, S1 CPU | the floor is at 0.85 and 0.73, and most of the instructions above it go |
| 2 | The key of the password from the cryptography library that is here for TLS | S8 | 2.4 of 8.7 ms are one call |

Nothing else has 5 % in it. S2, S3 and S4 spend their time in the kernel, on calls that each tunnel or each block
needs. S2 on two cores is 12 % behind the best program. Rounds three and four tried a runtime for each thread and fewer
wake-ups for it, and neither helped.

### The time of S2, won back

The small calls of a tunnel take 0.11 to 0.16 us each on the development machine, measured alone. One is different: an `accept` that
finds nobody takes 1.17 us, because Linux makes a socket and a file before it looks.

| Change | Calls saved for each tunnel |
| --- | --- |
| Accepted sockets inherit `TCP_NODELAY`, the three keep-alive options and `TCP_INQ` from the listener | 5 `setsockopt` |
| Nothing has been read from a new connection to the upstream, so the tunnel need not look at it before it waits | 1 `recvmsg` |
| After an `accept` the proxy asks with `poll` whether anybody else waits | 1 `accept4`, for 1 `poll` |
| One call gets the random bytes for subkey and sequence number | 1 `getrandom` |
| A tunnel with one closed side is looked at after 25 ms and not at once | 2 `getsockopt` |

On one core of the development machine, against the program without the repair of the urgent marks:

| Program | CPU for each tunnel |
| --- | --- |
| With that repair | 1.035 [1.022, 1.057] |
| Now | 1.010 [0.988, 1.033] |

### Idea 1: a short way for repeated plain requests

**What it does.** When a request without a body has gone out on a connection that was there before, the session keeps it as a
pattern: the head as it came and as it was sent on, both without the path. If the next read is the same head with another
path, the pattern gives what to send. The answer is written on in the same step if one read holds all of it and nothing in it
is unusual. Both messages pass through two buffers for each thread, and a waiting connection keeps no buffer.

**What it leaves to the general way.** Every request that differs in anything else, comes in pieces or brings another one along. Every
answer that is larger than 16 KiB, cut, chunked, interim, without exactly one length, a 204, 304 or 407, or that ends the
connection. TLS to the upstream proxy, `-forwarded` (its field is new for each request), the debug log level, and the
direct route. The change of ways happens before anything of a message has been passed on, and nothing is decided on the short way:
errors, their answers and their log lines come from the general one.

**What stays.** The look at the upstream connection before each request, the limits, the shutdown, and a new connection
when the old one has closed.

**Tests.** Two property tests and two that change every octet of a head compare both ways byte for byte. `tests/repeated.rs` has
16 cases on real connections.

**Result.** CPU for each request, new over reference, on one core of the development machine:

| Connections | Final program | Toy on tokio, the floor |
| --- | --- | --- |
| 64 | 0.908 [0.900, 0.916] | 0.857 [0.842, 0.877] |
| 512 | 0.825 [0.772, 0.851] | 0.711 [0.665, 0.759] |

The version before the review gave 0.850 [0.834, 0.885] and 0.887 [0.865, 0.920], so two runs differ by more than their intervals say.
The program's own instructions for each request fell from 15,600 to about 6,000.

**The limit: a client that changes a field with each request.** A trace id, a counter or a new cookie makes the head differ from
the pattern, so the request goes the general way, with the same bytes, limits and log lines as before. The gain is gone, and a
compare, a copy and up to eight patterns for each connection are lost. After eight patterns in a row that no request
matched the connection learns no new one. CPU for each request against `2b23a5e`, one core, 64 connections, development machine:

| Head of the client | Always the same | Plus a new `X-Trace-Id` in each request |
| --- | --- | --- |
| Only `Host` | 0.900 [0.881, 0.914] | 1.013 [1.001, 1.022] |
| `Host` and seven fields as from a browser | 0.904 [0.894, 0.920] | 1.031 [1.012, 1.042] |

So such a client pays 1 to 3 %. The load of the lab repeats its fields exactly, and its figures show only the good case. On the
laptop a new `traceparent` in each request brought S1max to 0.969 [0.951, 0.988] of round four, where the same value each time gave
1.244 [1.195, 1.275]. The next section repairs this.

### The short way when some values change

**What it does.** The path was the only gap in a pattern. Now a value becomes a gap too, once a request differs in it. Only the
gaps are read again, with the rules of the general way, and all the rest is compared as before.

**What never becomes a gap.** A field that this proxy has a rule for, such as `Host`, `Connection` or `Via`. A field that was not sent on
as it came, or that is there twice with the same value. A value that is empty, or has a tab or an outer space, goes the general way too.

**The limit now.** A pattern has at most four values as gaps. A client that changes more of them, or whose fields come and go,
still gains nothing and pays the 1 to 3 %.

**Tests.** The tests that change each octet of a head now cover the values as well. A random test sends up to five requests through one
pattern and compares each with the general way, byte for byte. One test on real connections changes two values.

**Result.** CPU for each request against `2b23a5e`, one core of the development machine:

| Connections, head of the client | `bb86abb` | With gaps for values |
| --- | --- | --- |
| 64, only `Host` | 0.894 [0.880, 0.911] | 0.905 [0.886, 0.923] |
| 64, plus a new `X-Trace-Id` in each request | 1.027 [1.007, 1.046] | 0.902 [0.886, 0.929] |
| 64, `Host` and seven fields as from a browser | 0.859 [0.847, 0.879] | 0.863 [0.848, 0.884] |
| 64, the same plus a new `X-Trace-Id` | 1.030 [1.011, 1.046] | 0.842 [0.823, 0.855] |
| 512, only `Host` | 0.811 [0.756, 0.846] | 0.803 [0.703, 0.848] |
| 512, plus a new `X-Trace-Id` in each request | 1.028 [0.993, 1.062] | 0.749 [0.726, 0.783] |

The four rows with 64 connections come from a build that differs only in a comment. All checks of round five were made again with the final
build, and they pass.

### Idea 2: the login key from the library for TLS

`libk5crypto` counts the 4096 rounds with SHA-1 in plain C. `aws-lc` is linked for TLS already and uses the instructions of the
processor. The proxy reads the encryption type, the salt and the rounds from the answer of the KDC that asks for a
proof, and gives MIT the key in a keytab in memory. MIT wipes it at the end of the login.

- **When MIT still makes the key.** If the KDC does not prefer the type that the request names first, if the type is neither AES
  with SHA-1 nor with SHA-2, or if anything in the messages is unusual.
- **An answer in another type.** A KDC may ask for a proof with one type and encrypt its answer for another. The keytab has no
  key for that. Then the login gets the password after all, before MIT reads the answer, so there is no second proof.
- **Fewer rounds than usual are refused**, as before: MIT then returns its own error.
- **Tests.** The keys of all four types against those of `libk5crypto`, whole logins with and without a proof and with answers in two
  types, and broken messages.

**Result.** The first answer of a new process came after 6.81 ms instead of 10.22, a ratio of 0.688 (medians of 880 starts each). This is
more than the 1.0 ms that a trial with OpenSSL had promised. The private memory after the login did not change.

### The filter race of round five

`bb86abb` against `2b23a5e` on the laptop, 12 blocks, 95 % intervals. Everything stays.

| Metric | One core | Two cores | One core, LAN delay |
| --- | --- | --- | --- |
| S1max, requests/s | 1.242 [1.231, 1.261], 133,800 to 166,800 | | |
| S1 CPU | 0.939 [0.912, 0.975] | 0.928 [0.919, 0.950] | 0.821 [0.811, 0.850] |
| S2 CPU | 0.982 [0.969, 1.016] | 0.944 [0.873, 1.004] | not measured |
| S8 | 0.870 [0.867, 0.877], 19.4 to 16.9 ms | | |

- S3, S4, S6 and the control group of S5 are level.
- The median echo of S5 rose to 1.156 [1.083, 1.468], 15.0 to 18.4 ms. It did not repeat: in the next race the same program had
  0.818 [0.692, 1.053]. So it counts as noise.
- S7 and S2 with the LAN delay are missing, because the laptop ran short of memory. The acceptance race covers them.

A second race of 8 blocks compared the short way before and after it took changed values, `d8234b7`. Both over `2b23a5e`:

| Metric, one core | `bb86abb` | `d8234b7` |
| --- | --- | --- |
| S1max, the same value each time | 1.255 [1.244, 1.277] | 1.235 [1.225, 1.264], 133,500 to 165,000 |
| S1max, a new value each time | 0.962 [0.940, 0.966] | 1.246 [1.226, 1.259], 134,100 to 165,900 |
| S1 CPU, LAN delay | 0.832 [0.770, 0.870] | 0.837 [0.800, 0.854] |
| S8 | 0.874 [0.863, 0.891] | 0.876 [0.861, 0.901] |
| S5, median echo | 0.818 [0.692, 1.053] | 1.035 [0.888, 1.233] |

`d8234b7` stays. With the same value it is level with `bb86abb`: S1max 0.987 [0.971, 1.008].

### Comments removed

At the wish of the project's owner, comments that repeat the code went from all of `ports/rust`: 1,451 lines became 426, of which 73 say why
unsafe code is sound. The code is the same token for token. These facts stood only there or are worth finding again:

- To set a timer and to take it back costs more than most waits, so the alarm of a connection stays set when a wait ends in time.
- To rest and to start again takes a tunnel about ten system calls, so it rests only after 500 ms without a byte.
- A running tunnel needs a task, a timer and two registrations with tokio, about 2 KB in all.
- To set the socket options on each accepted connection would take five system calls more than to inherit them from the listener.
- For a listener on which nobody waits, `accept` costs ten times as much as `poll`: Linux makes a socket and a file before it looks.
- A flow that brings less than 16 KiB each time is cheaper to copy than to splice.
- A block of memory for each short name in a tunnel's log record would lie between larger free ones and keep whole pages in the process.
- `async` functions have room for each argument twice, so the futures of tunnels borrow their streams or box what is rare.
- A record of times that went by, for a clock that is set back, grows by some 120,000 entries for each year of use.

### Checks of round five

Conform (contract v2.3.10) passes with one and with two workers, the tunnel traces with seeds 18269, 40711 and 52963, and the breaker traces with
seed 7321. The hasty variant passes conform with one and with two workers, and the tunnel traces with seed 18269. `lab check`, `lab native` and `./profile.sh check` pass, and so do all 316 tests, 319 with the gaps for values.

### What the review of round five found

Five faults, all repaired before the race. The first four have a test that fails without the repair.

| Fault | Now |
| --- | --- |
| A login failed if the KDC encrypted its answer for another type than it had asked for | The login gets the password for such an answer |
| After a failed request of the short way the next one had what was left of the old read limit | Only a request that changes to the general way takes its limit along |
| After such a failure a malformed request got its 400 without `Connection: close` | Every request begins with the same state on both ways |
| A direct connection outlived a request of the short way | It ends there too |
| `ETIMEDOUT` from the socket of the upstream gave a 502 and not a 504 | Both ways ask the same function |

### Rules without a test, and flags that stay

When the comments went, 32 places got a flag: a reader has to know something there that the code does not enforce. Then each rule of the
running program was broken once on purpose. Ten rules could be broken without a failing test, and an eleventh failed only a test of
something else. Now each has its own:

| Rule | The test that fails when it is broken |
| --- | --- |
| A request that went out in part is not sent again, on both ways | `a_request_that_went_out_in_part_is_finished_and_never_repeated` |
| The server returns only after the record of each tunnel | `every_tunnel_is_over_when_the_server_returns_from_a_forced_end` |
| A refresh that nobody waits for is still under way | `a_refresh_that_nobody_waits_for_is_not_started_twice` |
| The cooldown counts from the end of the attempt | `the_cooldown_begins_when_the_attempt_ends` |
| A refresh that is refused without an attempt is no failure | `a_refresh_refused_without_an_attempt_does_not_count_as_a_failure` |
| A doubtful ticket is not asked again without a new login | `a_doubtful_ticket_is_not_asked_again_when_the_kdc_declines_a_new_one` |
| A lost ticket during the pause gives the end of the pause | `a_ticket_that_ends_during_the_pause_gives_the_end_of_the_pause` |
| A body behind `Expect` is awaited only if somebody asked for it | `a_body_that_nobody_asked_for_is_not_waited_for` |
| A body that the server asked for is awaited behind the answer | `a_body_that_the_server_asked_for_goes_out_behind_a_complete_answer` |
| The fault at rest is noted before the sockets go back to tokio | `the_fault_is_in_the_record_even_if_the_tunnel_cannot_go_on` |
| A pipe that still holds bytes is not used again | `bytes_left_in_a_pipe_never_reach_another_flow` |

Two more breaches change nothing that can be seen. `end_idle` looked for late bytes, and so does the task that it starts, so the first look
is gone. `check` limits the wait for the password file, and so does the reader of the file.

These flags stay as they are:

- `Span`, positions that fit only their own buffer: a borrow would need a buffer that never moves, and a test compares random heads with `httparse`.
- `plain_line`, eight bytes at a time: the hot path needs it, and the same test covers it.
- `Short`, the name inside the record: the reason is how glibc hands out memory, and no type can say that.
- `Stream` over `Tcp`, bytes counted below TLS: the types nest in only this way already.
- `answer_pauses` and the malformed answer in `relay_response`: a breach of either fails in a test.
- The branch of the queue without a ticket: a breach fails in a test.
- `WORTH_SPLICING`, `SPACE` and `is_worth_trimming`: measured values, and the measurements are in this file.
- The tests that start themselves again: only a process of its own has a clean standard error output and table of descriptors.
- The 300 ms in the terminal test: nothing outside the program shows when the echo goes off.

### Answers to the shared ideas of round four

| Idea | Answer | Evidence |
| --- | --- | --- |
| Plain requests in an event loop (Go) | adopted, in another form | idea 1. The loop itself would win 2 to 3 %: the toys on epoll and on tokio |
| A loop at 90 % of its CPU hands tunnels to a sleeping one (Blood) | had it | a thread of tokio that sleeps takes waiting tasks from a busy one. The two threads of S4 share the work, see round four |
| What only the exchange needs leaves the record (Blood) | had it | the exchange ends with its task, and the tunnel gets one of its own (round three). 472 bytes, and 224 at rest |
| PBKDF2 and AES from OpenSSL (Blood) | adopted, from another library | idea 2. `aws-lc` is part of the program already, and the private memory after the login is the same: 1,164 KiB |
| An upload splices at once (Rust) | had it | round four |
| The table passes messages on (Rust) | had it | round four |
| One timer before all limits (Rust) | tried without a gain | round four |
| Fewer wake-ups between two loops in S4 (Go) | not practical | tokio decides which thread waits for events |
| Empty the buffer pools after a burst (Go) | had it | there is no pool |
| Drop the look at the upstream connection before each request (Go) | not adopted | it costs no system call here. tokio knows from the last read that the socket was empty |
| One buffer that is cleared once (Blood) | adopted on the short way | idea 1 |
| A bulk loop pauses before it waits (Blood) | not adopted | no gain for Blood, and tokio waits by itself |
| Send again only when the poller reports room (Blood) | had it | tokio waits for the poller after a full socket. Conform has cases for slow readers, and they pass |
| Give the pages of the program file back (Go, Blood) | not adopted | no gain in the control group |

The facts for everybody: the first three come from this port or were tested here in round four. An answer that comes while the request is
being written is read (`an_answer_before_the_whole_body_ends_the_client_connection`). A tunnel at rest takes its times along
(`the_idle_limit_counts_from_the_last_byte_also_at_rest`).

## Round six, 29 December 2026

### A slow client holds less

In S6 64 clients read 32 KiB a second each from bodies of 64 MiB. The proxy held 135 MiB, and 128 MiB of that was in the kernel, for its sockets:

| Where, in MiB | Before | Now |
| --- | ---: | ---: |
| Waiting to go to the clients | 64 | 10 |
| Received from the upstream and not read yet | 64 | 6 to 7 |
| Peak of the whole proxy | 135 | 23 to 24 |

The bound is Blood's: `TCP_NOTSENT_LOWAT` on the socket of the client. It starts at 128 KiB. It doubles when the client takes twice as much with at
most 0.1 s of waiting, and halves after 0.4 s of waiting. Above 256 KiB there is none. Two things differ:

- **The receive buffer on the side of the server does not grow while the room is at its smallest.** The first bytes always go fast, because the way
  to the client is still empty. When Linux sees much read in one round trip, it enlarges that buffer for good, on the loopback to 1 MiB and more.
  `SO_BUF_LOCK` stops it. The proxy lets go when the room grows, at the end of the body, and as soon as it has to wait 5 ms for the server: then the
  client is not the slow side.
- **The socket remembers its room.** A quick client pays for the start with its first large body, and later one `getsockopt` for each body above
  256 KiB.

The race on the laptop chose the size, with 12 blocks for each program against the end of round five, where S6 peaked at 135.1 MiB:

| Smallest room | S6 peak memory | MiB | S6 p99 of the quick clients | Download CPU | Result |
| --- | --- | ---: | --- | --- | --- |
| 32 KiB, and the proxy reads no more at once | 0.557 [0.556, 0.557] | 75.2 | 1.133 [1.080, 1.169] | 0.989 [0.965, 1.005] | dropped, the p99 was over the limit |
| 64 KiB | 0.571 | 77.0 | 1.040 [1.004, 1.199] | 1.006 | dropped |
| 128 KiB | 0.591 | 79.7 | 1.033 [1.004, 1.158] | 1.007 | dropped |
| 128 KiB, and the buffer held | 0.195 [0.193, 0.197] | 26.3 | 0.986 [0.948, 1.045] | 0.989 [0.963, 1.000] | in |

A small room is filled often, and each time for all 64 clients at once, since they read in step. With 32 KiB the proxy made 264 calls of `splice` a
second on the development machine, with 64 KiB 171 and with 128 KiB 86. Before there were none, because all 128 MiB were in the kernel at the start.
The first three programs did not win the 21 to 60 MiB on the laptop that they had on the development machine, because there the buffers grew anyway.

**A kernel before 5.14** does not know `SO_BUF_LOCK`. The call fails, and the proxy goes on without the hold. Then it is the third program of the table:
the room of the client still has its bound, and the receive buffers may grow.

**A server far away.** The hold alone made the first large body of a connection slower, because the buffer could not grow with the distance. With a round
trip of 30 ms, in ms for the first body of a new connection:

| Body | End of round five | Hold until the room grows | Now |
| --- | --- | --- | --- |
| 1 MiB | 242 to 272 | 392 to 452 | 271 to 272 |
| 4 MiB | 302 | 392 to 513 | 331 to 332 |
| 16 MiB | 423 | 604 | 423 to 453 |

An earlier form of this text said that a buffer never grows again after a hold. That was wrong. It grew to 6 MiB in each of these runs.

With little room one `splice` often brings less than 16 KiB. That ends splicing only when there is no bound. Otherwise the proxy went back to
copying in 19 of 150 runs of a test, and copied 700 KB of 1 MiB. The first form of this rule also took zero bytes, the end of the sender, for a
small piece. `an_answer_that_ends_the_connection_ends_it` and conform (RULE-64) found it.

Only downloads have the bound. Uploads had it too at first, until the review below. Bodies that go on in chunks and tunnels do not pass `splice_body`.

Tried with the room of 32 KiB and dropped:

- A program that forgot the room after each body. It needed 1.135 [1.107, 1.175] of the CPU for downloads of one that remembers it.
- A rule that waits for 192 KiB before the room grows, and then in two larger steps. The receive buffer grew in 188 of 300 runs with a client that
  reads nothing. With the simple rule it grew in 54 of 400. With the hold it has not grown in 40.

### What the review of round six found

One reviewer that had not worked on the port read the whole difference to round five. Each finding was checked against the code and the contract.

| Finding | Result |
| --- | --- |
| A bounded upload to a slow server that has already answered moves in large steps. Between two of them it looks stopped, and the proxy would cut it (HTTP-18) | right. An upload has no bound any more (`only_a_download_has_a_bound`) |
| A tunnel inherits the bound of a download before it on the same connection | right. The proxy takes it off (the same test) |
| The password file is checked twice before a login. If it vanishes in between, the breaker counts an attempt that sent nothing (BREAKER-8) | right, and older than this round. There is one check now (`an_admitted_attempt_is_not_refused_again`) |
| `a_refresh_that_nobody_waits_for_is_not_started_twice` passes if a refused ticket starts no refresh at all | right. The test waits for the refresh first |
| The test for a forced end proves neither that the records of the tunnels are written nor that tunnels at rest have one | right. `a_forced_end_leaves_a_record_of_every_tunnel` does both |
| The test for the cooldown would miss a return to the time that the caller hands in | true, but no fault. The proxy never hands in a time that is still to come, so both give the same end |

Each new test fails when its repair is taken out.

### Types in place of conventions

Each rule here hung on the order of statements or on a habit. A breach now does not compile, or there is no place left for it:

| Rule | What keeps it |
| --- | --- |
| A refusal without an attempt is no failure, and the cooldown counts from the end | a `Refusal` does not fit where the breaker counts, and the breaker does not learn when the attempt began |
| A ticket that has just failed is not asked again if the login brought no new one | `log_in` says whether the ticket is new, and the compiler wants an answer |
| The fault that a tunnel met at rest is in its record | `Relay::resume` takes it along |
| Nobody takes a place in the resting table while a tunnel is registered for it | the `Vacancy` holds the lock |
| One task works on the tunnels at rest | the `Keeper` owns the only poll |
| A drop of a tunnel resets both connections | only `Relay::commit` makes a relay, and it arms both sockets |
| The accept loop holds no slot while a client waits | the task of the client takes it |
| Only a request that changes to the general way takes its read limit along | the short way returns the deadline with that request, and the session has no field for it any more |

The last of them is on the short way. The CPU for each request against the end of round five, in turns of 100 ms on the development machine:

| Program | Equal heads | A changing field |
| --- | --- | --- |
| All types but the deadline | 1.010 [1.003, 1.017] | 1.013 [0.992, 1.028] |
| With the deadline as a value | 0.993 [0.981, 1.001] | 1.001 [0.972, 1.020] |

These ideas stay out, because they make the code longer and rule out no real mistake:

- A value that only the end of all sessions gives: `run` is short, and its test fails if it returns early.
- One state for a TGT in place of `proven` and `doubtful`: it can be both at once, so nothing would be impossible.
- One state for the four flags of an upload: two futures share it, so it needs atomics with conversions, about 25 lines more. The
  combinations that it would forbid do no harm.
- `Idle` and `Working` in the token queue: the same shape as the `Option` there. A better name for the field did the job.
- A token for "no byte has gone to the client" that allows another attempt: a CONNECT and a request without a kept connection would
  have to make one too, so a wrong one compiles just as well. A test finds both breaches.

### Answers to the shared ideas of round five

| Idea | Answer | Evidence |
| --- | --- | --- |
| The last plain request as a pattern, and gaps for the values that change (Rust) | had them | idea 1 of round five |
| The key of the password from the library for TLS (Rust) | had it | idea 2 of round five |
| Little room for a slow client (Blood) | adopted and extended | the bound above. It also keeps the receive buffer of the upstream connection small, from Linux 5.14 on |
| Equal field lines are not parsed again, and the date is written once a second (Blood) | had them | the pattern compares the whole head, and `http_date` keeps its text for a second |
| The same, line by line (Blood) | had it, in another form | the gaps of the pattern |
| The loop waits up to 200 µs in its own epoll set, or 100 µs with one loop (Go) | not practical | it saves calls through the runtime of Go. A thread of tokio waits in `epoll_wait` itself, 1.94 times for each request of S1, and to look without waiting would keep a processor busy |
| A new connection wakes one loop and not all (Blood) | had it | one task accepts, so one thread wakes |
| A plain first answer goes the short way too (Go) | not adopted | no scenario measures it, and it won nothing for Go. Here the first request makes the pattern |
| `io_uring` with one call for each batch (Rust) | tried without a gain | the toys of round five |
| Accepted sockets inherit their options, `poll` before `accept`, one `getrandom` for each token (Rust) | had them | the time of S2, won back, in round five |

The facts for everybody: the floor, the changing field and the check of the 2xx header section come from this port or were tested here. One task
accepts all waiting clients in step with the other tasks of its thread, and conform has a case with 600 busy tunnels, which passes with one and
with two workers.

## The last exchange, 30 December 2026

Ideas of round six and of Goose's first round. One goes in, as a repair, and nothing is worth a race. S2 is first, because this port needed the most
CPU there on two cores.

### What a tunnel costs

**Calls.** Counted in S2 with 300 tunnels a second on one core. Goose has 33 calls, and this port 44.4:

| Calls | What for |
| ---: | --- |
| 8.0 `epoll_wait` | the wake-ups. Some of them only repeat what a read has already found |
| 10.5 `recvfrom`, `recvmsg`, `sendto` | both heads, the agreement, 64 bytes each way and both ends. 0.5 of them find nothing |
| 5 `socket`, `connect`, `epoll_ctl`, `getsockopt`, `setsockopt` | the connection to the upstream, its error, and no separate acknowledgement |
| 5 `setsockopt` | no delay, three for keep-alive, and the count of unread bytes. A dialled socket has no listener to inherit them from |
| 4 `setsockopt` | a tunnel that breaks ends with a reset and not like a complete one (`SO_LINGER`), on and off for both sockets |
| 6 `shutdown`, `epoll_ctl`, `close` | the end of both sockets |
| 3 `accept4`, `poll`, `epoll_ctl` | the client's connection, and whether anybody else waits |
| 2 `getrandom` | subkey with sequence number, and the confounder of libkrb5 |
| 1 `write` | the log record |

On two cores there are three more `write`, which wake the other thread.

**What less would bring.** Two rough programs, against the end of round six, in turns of 100 ms on the development machine:

| Program | CPU for each tunnel |
| --- | --- |
| No `getsockopt` after `connect`, no `shutdown` for the last end, no read that finds nothing | 0.989 [0.983, 0.998] and 1.000 [0.977, 1.022] |
| The same without the four calls for the reset | 0.976 [0.934, 0.999] |

The second one breaks TUNNEL rules and is only a bound. Both are below the 3 % that a race asks for, so neither goes in.

**Instructions.** 104,000 for a tunnel under callgrind. 16,400 of them are one `rep stosb` over 16 KiB, which callgrind counts for each byte. The token takes
32,900, and 23,800 of these are the encryption in libkrb5. **The keys that Kerberos derives from the session key are kept with the ticket:** one
`krb5_key` lives as long as the ticket, and to find the derived key in it takes 203 instructions. Only a sixth of the CPU of a tunnel is spent
outside the kernel.

### Answers to the ideas of Goose's first round

| Idea | Answer | Evidence |
| --- | --- | --- |
| Head and content in one call, and a receive that comes back short ends the reading | had it | 6.0 calls for a request of S1: 2 `recvfrom`, 2 `sendto`, 1.95 `epoll_wait`. One of the `recvfrom` is the look at a kept connection |
| Accepted sockets inherit their options | had it | round five |
| No call asks for what epoll has told, and the last end is left to `close` | tried without a gain | the first rough program above |
| `splice` for bodies, through pipes that are opened on demand | had it | pipes of 1 MiB since round three |
| Smaller slots for connections | had it, in another form | the resting table. 7.4 MiB with 1,600 tunnels, the least of the four |
| The ticket is prepared once, with the derived keys | had it | above, and round two |
| The key of the password from OpenSSL, in a keytab in memory | had it | aws-lc, round five |
| One pass over a field line, field names as numbers, the date once a second | had it, in another form | the pattern with gaps compares the head as a whole |
| `TCP_NOTSENT_LOWAT` for every client, and a tunnel with bulk data ends it | had it, in another form | round six. Every tunnel begins without it here |

The traps of that list:

- **The end of a connection behind a short receive.** The proxy looks at a kept connection before each request
  (`an_upstream_that_closed_meanwhile_is_dialled_again`).
- **A refused CONNECT whose body breaks.** It returns an error, and only an agreement opens a tunnel.
- **A KDC that names another realm.** It cannot meet a key for the old name, because the login ends first: the second request counts as the proof.
  A test KDC with `canonicalize = true` got two requests, and then the login failed with "additional password proof refused". So this port does not
  follow a login to another realm. The contract leaves that free.
- **The order of the encryption types.** The key is made only for the type that the request named first (`key::wanted`).
- **The end of the ticket.** Each token asks for it first (`mint`), so a request that has waited gets no token from an expired ticket.

### Answers to the ideas of round six

| Idea | Answer | Evidence |
| --- | --- | --- |
| Ask the socket once, after 256 KiB, how much is unsent (Go) | not adopted | the buffers are full by then. S6 is at 26 MiB here and at 87 there |
| **No bound for an answer to a request whose body is still on its way (Go)** | **adopted** | below |
| The key that proves the login also opens the reply (Go) | had it | it stays in the keytab until the login ends, and `key::answers` says if it fits |
| The key of the password with single steps of SHA-1 (Blood) | had it | aws-lc |
| The pattern with gaps, for requests and answers (Blood) | had it for requests | its answer is read in one pass on the short way |
| No look at an idle connection, loops before other tasks, fewer libraries (Blood) | not adopted | ruled out by a count there. The look is what finds a closed connection |
| `poll` before `accept` (Go) | had it | round five |
| Wipe the key of the password on every way out | had it | the key and the password wipe themselves, and the keytab is closed by its `Drop`. A typed or piped password stays in memory anyway |
| A test has to count that the short way was taken (Blood) | had it | without the pattern `a_request_that_went_out_in_part_is_finished_and_never_repeated` fails |
| A linear value spreads to its holders (Blood) | not practical | Rust has no linear values |

The other forms of the bound, the held buffer and its traps came from this port.

**The answer that comes during the upload.** A server may answer before it has read the request, and a client may read nothing until it has sent all of
it. Then the buffers on the way have to take the whole answer. The test sends 24 MiB up:

| | Largest answer that passed |
| --- | --- |
| Without a proxy | 3 MiB |
| Round five | 8 MiB, the largest that was tried |
| Round six | 3 MiB |
| Now | 8 MiB, the largest that was tried |

So round six was no worse than no proxy, but it had taken something away. Now an answer has the bound only when the request is complete, and a bound from
an earlier answer on the connection comes off (`an_answer_that_comes_during_the_upload_has_no_bound`).

**The client that sends before it reads.** Root asked about this fault, which the review of the Go version found. A client sends a GET and then a
POST of 16 MiB on the same connection, and reads nothing until all of it has gone. The largest first answer that passed, in two runs with sizes up to 4 MiB:

| First answer | Round five | Round six | Now |
| --- | --- | --- | --- |
| to a GET, the POST follows at once | 3 MiB | 200 KiB | 3 MiB |
| to a GET, the POST follows after 300 ms | 3 MiB | 200 KiB | 4 MiB |
| to a POST whose body has gone | 3 MiB | 200 KiB | 4 MiB |
| in chunks (six runs) | 3 MiB, mostly 4 | 3 MiB, mostly 4 | 3 MiB, sometimes 4 |
| in chunks, after an answer of 300 kB that the client has read | 4 MiB | 200 KiB | 4 MiB |

The smallest size with a bound was 512 KiB, and it stopped for ever. About 4 MiB is where the buffers of Linux end, also without a proxy.

- A client with bytes waiting in its socket gets no bound. While a bound holds up an answer, the proxy looks again every 500 ms and lifts it. That
  also lets go of the held receive buffer.
- The last row is a second fault, found here. The bound stayed on the socket for the next answer, and an answer in chunks never looked at it. Now it ends with
  its own answer. Only a quick client's socket remembers that it needs none.

The tests are `a_client_that_sends_all_before_it_reads_does_not_wait_for_ever` and `the_bound_ends_with_the_answer`. Both fail without the repair.

**What the review found.** One review by another model, on the difference to round six. Each of these is repaired, with a test that was red before:

| Fault | Repair |
| --- | --- |
| After an urgent byte Linux counts no waiting bytes, although more come behind the mark. The client above waited for ever again | the look also asks for the mark |
| A client reads the answer on one connection first, and the server sends it only when the answer on the other is written. Nothing waits in a socket there | the bound goes after 10 s in which the client takes nothing |
| An answer began during the upload, and got the bound after a short piece, when the copy was entered again | the decision is made once for each answer |
| A test could wait for ever for a bound that had come and gone | a limit, and a small receive buffer |
| Two guards had no test of their own, and the upload in `only_a_download_has_a_bound` was too small for a bound | two more tests, and a larger upload |

The 10 s come from a measurement. In S6 a client reads 32 KiB/s, and Linux lets the sender go on only when much of its buffer is free. So
nothing moves for about 4 s at a time, and a shorter limit would take the bound from the clients that it is for. Seven copies of the source, each without
one of the guards, fail at least one test each.

**Four more from the reviews of Go and Blood.** All four were here, and each has a test that was red before:

| Fault | Repair |
| --- | --- |
| The 10 s are fixed. With a shorter `-response-timeout` the answer on the other connection became a 504 before the bound went | a third of the timeout, if that is shorter. |
| A client with a bound kept its place until another one had waited for 3 s and got a 503. Without the bound its answer would have gone into the sockets | a client that waits for a place ends every bound within 500 ms |
| At `-drain-timeout` an answer was cut that would have gone out without the bound | the signal ends every bound at once |
| The clock began again only when the proxy could write. A client that reads steadily but slowly lost its bound | the clock begins again whenever the client acknowledges something (`TIOCOUTQ`) |

How many steady clients lost the bound, of those that could be watched, in 60 s:

| Each client reads | Before | Now | Longest time without an acknowledgement |
| --- | --- | --- | --- |
| 32 KiB/s, as in S6 | 0 of 59 | 0 of 54 | 2.8 s |
| 16 KiB/s | 19 of 53 | 0 of 54 | 6.5 s |
| 8 KiB/s | 54 of 54 | 30 of 30 | 15.5 s |
| 32 KiB/s, with `-response-timeout 5s` | 0 of 54 | 36 of 54 | 3.5 s |

The last two rows are the price. An answer that waits for another one must come first, and the proxy cannot tell such a client from one that is only
slow. The silences are long here because a segment on the loopback has 64 KiB. On a network with segments of 1,460 bytes they should be shorter,
which was not measured.

S6 lasts 5 s, so it could not show this. A paused clock in a test jumps to the next timeout whenever the sockets are quiet for a moment. So the test with
the short timeouts runs in real time. Each guard was taken out on its own, and at least one test failed each time. Four guards had lost their test at first,
because the tests have a response timeout of 3 s and the new share of it lifted the bound before them.

## The closing round, 31 December 2026

Every port got the ideas of all the others, and the counts of all four programs. Only ideas from there could go in. Each one was raced by itself
against the program of the last exchange, in 16 blocks.

### The filter race

| Idea | Target | CPU or rate against the base | What became of it |
| --- | --- | --- | --- |
| `seal`: aws-lc encrypts the tokens, no longer libkrb5 | S2 CPU, one core | 0.966 [0.956, 0.970] | stays |
| `memory`: buffers that are not cleared, and fewer allocations for a token | S2 CPU, one core | 0.985 [0.974, 0.9996] | to the bundle |
| `tick`: one timer that rings before all limits | S2 CPU, two cores | 0.972 [0.957, 0.985] | to the bundle |
| `reset`: six system calls less for the start and end of a tunnel | S2 CPU, one core | 0.998 [0.987, 1.011] | goes |
| `answers`: the last answer head as a pattern | S1max rate | 0.973 [0.968, 0.983] | goes, it is slower |

`seal` also took 5.0 % of the CPU of S2 and 2.5 % of that of S1 with the delay of a LAN, and 2.4 % of S2 on two cores. `memory` took 2.0 % of S2 with that delay, and
1.9 % of the memory of S5. `reset` gained 1.5 % on two cores, which was not its target. Nothing did harm beyond the limits of the round.

### The bundle race

`memory` and `tick` together, against the program with `seal` only. 16 blocks, 452 rows and none invalid.

| Metric | Bundle against the program without it |
| --- | --- |
| S2 CPU, two cores | 0.943 [0.926, 0.951] |
| S2 CPU with the delay of a LAN | 0.968 [0.960, 0.980] |
| S2 CPU, one core | 0.983 [0.970, 0.987] |
| S2 p50, two cores | 0.981 [0.978, 0.988] |
| S1max rate with a changing field | 1.005 [1.003, 1.020] |
| S1 p99, two cores | 1.051 [1.020, 1.147] |

The last line is a loss, and the only one whose interval excludes 1. It is inside the limit of 12.5 % for a p99. The p50 and the CPU of S1 on two cores did not change.

The first line decides, so both stay.

- **`memory`.** Reads go into memory that nobody cleared, so the first read of a tunnel no longer clears 16 KiB. The token is written from its end to its
  start into one buffer, and two buffers have the size that they will need. A tunnel calls the allocator 68 times, and 106 times before.
- **`tick`.** A new limit that would ring before all others wakes the thread that waits for events. With two or more threads, one timer now rings
  every 20 ms while clients arrive, so a new limit is seldom the first. On two cores a tunnel has 0.2 such wake-ups, and 3.0 before. The timer stops when
  nobody comes.

### Tokens that aws-lc encrypts

libkrb5 encrypts AES with plain C. aws-lc has the instructions of the processor for it, and it is in the program already for TLS. So
`src/auth/krb5/seal.rs` derives the keys once for a ticket, for the four AES types of RFC 3962 and RFC 8009, and encrypts each authenticator with them.

- Before a ticket uses its seal, libkrb5 must decrypt a probe that the seal made. If it can't, libkrb5 encrypts the tokens of that ticket as before. It also does so
  for every other type of key.
- The test lets libkrb5 read what the seal wrote, for each of the four types and each length from 0 to 99 bytes. A changed byte must be refused.
- The subkey, the sequence number and the 16 random bytes in front of the text come from one `getrandom`. Before, libkrb5 made a call of its own.

### Tried without a gain

- **`reset`.** The proxy asked for a reset only when a tunnel broke, in place of asking at its start and taking it back at its end. Counted, a tunnel needed
  six calls less. The race did not see it. There was also a price: a proxy that is killed would have ended its open tunnels like complete ones.
- **`answers`.** An answer head that is equal to the last one but for its date was not parsed again. A request of S1max needed about 900 instructions
  less, and yet the rate fell by 2.7 %.
- **A pause between two pieces of a bulk copy.** Downloads 1.010, 1.000 and 1.003 of the CPU, uploads 0.998, 1.002 and 1.012.
- **Smaller pipes for bodies.** 512 KiB: 1.001 down, 1.011 up. 256 KiB: 0.997 and 1.009.
- **`malloc_trim` once more**, with 1,600 tunnels at rest. It gives nothing back.

The last three were measured on the development machine only, and did not reach a race.

### Answers to the whole pool

`From` names the lists: rounds 1 to 6, and Goose's rounds G1 and G2 with the last exchange. An older answer that still holds stands here with its round.
**Bold** marks what this round looked at again.

| Idea | From | Answer | Evidence |
| --- | --- | --- | --- |
| **Requests** | | | |
| Status line, fields and body in one buffer and one write (Go); head and content in one call (Goose) | 1, G1 | had it | 2.0 `send` for each request, one each way |
| A receive that comes back short ends the reading (Goose) | G1 | had it | `TCP_INQ` tells how much is left, round three |
| Plain messages without the general parser (Go) | 1 | had it | the program has no general HTTP library |
| Fields as offsets, heads in one buffer for each thread (Rust) | 1 | had it | round one, idea 8 |
| Known fields as bits, a table of token characters, the date once a second (Blood, Rust, Goose) | 1, 2, 5, G1 | adopted | round two, S1max 1.027 |
| A silent connection stays in epoll (Blood) | 1 | had it | 0.004 `epoll_ctl` for each request |
| Direct system calls that cannot block (Go) | 2 | had it | tokio calls `recv` and `send` itself |
| Fewer passes over a head (Blood, Rust) | 2, 3 | adopted | round three, S1max 1.034 |
| Heads without the formatter (Rust), plain heads with fewer steps (Go) | 2 | adopted, had it | round two, S1max 1.039 |
| 16 KiB with the first read (Blood) | 2 | had it | every read of a head or a body asks for 16 KiB |
| One lazy timer for a connection, no two-way exchange without a body (Rust) | 3 | adopted | round three, S1max 1.051 |
| Keep only spare buffers that take a whole read (Blood) | 3 | had it | an idle connection has no buffer |
| A client moves to an event loop after four plain requests (Go) | 4 | adopted, in another form | the short way of round five, idea 1. A toy showed 2 to 3 % for the loop itself |
| No look at an idle upstream connection before a request (Go, Blood) | 4, 6 | not adopted | the look costs no system call here: tokio knows from the last read that the socket was empty. The answers to Goose's first round above count it as a `recvfrom`, which is wrong. Without the look a closed connection would end a request as a 502 |
| **One buffer that is cleared once (Blood)** | 4 | adopted | as `memory`. Here a buffer is no longer cleared at all |
| The last request as a pattern (Rust, Go), gaps for what changes (Rust, Blood, Goose), equal field lines not parsed again (Blood) | 5, 6, G2 | adopted | round five, S1max 1.255, and 1.246 with a changing field |
| **The pattern for answers too (Blood, Goose)** | 6, G2 | tried without a gain | S1max 0.973 [0.968, 0.983], so it is slower, although a request needs about 900 instructions less |
| One pattern for all connections of a loop, so that a new one can use it (Goose) | G2 | not adopted | it helps only the first request of a connection, and no headline metric counts those. The connections of S1max stay open |
| A plain first answer goes the short way (Go) | 5 | not adopted | the same reason, and no gain for Go |
| Conventions as types (all) | 6 | adopted | round six |
| **New tunnels and tokens** | | | |
| Tokens from fixed parts (Go, Rust, Blood) | 1, 2, 3 | adopted | round two, S2 CPU 0.946 |
| AP-REQ from libkrb5 with own framing (Rust, Blood) | 1 | had it | round one, idea 3 |
| Token on the serving thread or in the event loop (Rust, Blood) | 1, 2 | had it | round one, idea 5 |
| **The proxy builds the authenticator itself, and the derived keys stay with the ticket (Goose); only AES goes this way (Go)** | G1, 1 | adopted | S2 CPU 0.966 [0.956, 0.970]. The rest of that idea was here since round two |
| One `getrandom` for subkey and sequence number (Rust) | 5 | had it | round five |
| Plain CONNECT and 200 without the general parser (Go) | 1 | not practical | there is none to go around |
| Fewer allocations, one watcher for all clients (Go) | 2 | had it | a session has one task |
| Accepted sockets inherit their options (Rust, Blood, Goose) | 2, 5, G1, G2 | had it | round five |
| `accept4`, and `poll` before `accept` (Blood, Rust, Go) | 2, 5, 6 | had it | one of each for a tunnel |
| A first read right after the accept (Blood) | 2 | had it | the first read of a new connection doesn't wait for an event |
| Tunnels and clients in the event loop from the accept on (Go) | 3 | had it | round one |
| Closing log lines in one place (Go) | 3 | not adopted | one `write` for each tunnel. At the rate of S2 two tunnels seldom end together, so there is little to join |
| **Fewer system calls for the start and end of a tunnel (Blood, Goose)** | 3, G1, G2 | tried without a gain | six calls less, S2 CPU 0.998 [0.987, 1.011]. A killed proxy would also have ended a tunnel like a complete one |
| The last ACK of the handshake leaves with the first data (all) | 3, G2 | adopted | round three: it avoids a reset by the kernel |
| The key of the password from OpenSSL or the TLS library, in a keytab in memory (Blood, Rust, Goose) | 4, 5, 6, G1 | adopted | round five, S8 0.870 |
| The key that proves the login also opens the reply (Go) | 6 | had it | round five |
| **Open tunnels and memory** | | | |
| No copy buffer in an idle tunnel (all) | 1 | had it | round one, idea 2 |
| All open tunnels in one event loop (Go) | 2 | had it | with one worker a tunnel is one task of that loop |
| Only the descriptors of an open tunnel (Go) | 2 | adopted | round three |
| The memory of a burst goes back (Go) | 2 | adopted | round three |
| State only while a step runs (Rust, Blood) | 2 | adopted | round two, S5 0.649 |
| Tunnels rest in a table, a small task for each open one (Rust) | 3 | adopted | round three, S5 0.713 and 0.959 |
| Half the record of an open tunnel (Go); what only the setup needs goes back (Blood, Goose) | 3, 4, G2 | had it | 224 bytes at rest |
| The table passes messages on (Rust) | 4 | adopted | round four |
| Empty the buffer pools after a burst (Go) | 4 | had it | there is no pool |
| Give the pages of the program file back (Go, Blood) | 3, 4 | not adopted | no gain in the control group |
| Smaller slots, fewer globals for each thread (Goose) | G1 | had it, in another form | the resting table |
| `malloc_trim` after a login (Goose) | G1 | had it, in another form | it runs after many tunnels came to rest. Goose gave this one up |
| **Bulk data** | | | |
| `splice` for bodies and tunnels, through pipes on demand (all) | 1, G1 | had it | round one, ideas 4 and 7 |
| Pipes of 256 KiB, 512 KiB or 1 MiB (Rust, Blood, Go) | 2, 3 | adopted | round three: 1 MiB, S4 CPU 0.947 |
| 32 pipes, and the first of them grow to 1 MiB (Goose) | G2 | had it | up to 32 large pipes for the process, half of what Linux gives a user |
| Half as many pipes, all of 1 MiB (Goose) | G2 | not adopted | half of the tunnels on two cores copied, 2.5 times the CPU for Goose |
| The start of a body leaves with the head (Rust); an upload splices at once (Rust) | 3, 4 | adopted | rounds three and four |
| **A bulk loop pauses before it waits (Blood)** | 4 | tried without a gain | after each piece, 256 KiB or 1 MiB: 1.010, 1.000 and 1.003 of the CPU of a download, on the development machine |
| Send again only when the poller reports room (Blood) | 4 | had it | tokio does that after a full socket |
| **Slow clients** | | | |
| Little room at first, more for a quick client (Blood); 128 KiB and a held receive buffer (Rust, Goose, Blood) | 5, 6, G2 | adopted | round six, S6 peak 0.195 |
| The same without the hold, or with 32 or 64 KiB, or in larger steps (Rust) | 6 | tried without a gain | round six |
| The bound is forgotten after each body (Rust, Goose) | 6, G2 | tried without a gain | round six: 1.135 of the CPU of a download |
| 128 KiB for every client, and a tunnel ends it, or does not (Goose) | G1 | had it, in another form | a tunnel begins without a bound here, so nothing has to end it |
| Ask the socket once after 256 KiB (Go), the hold tied to that (Go) | 6, G2 | not adopted | the buffers are full by then. The peak was 87 MiB there and 26 here |
| The hold ends after 1 ms, or after 5 ms and for good (Blood) | G2 | had it, in another form | it ends after 5 ms of waiting for the server, and comes back with the smallest room |
| `TCP_WINDOW_CLAMP`, a smaller receive buffer (Goose) | G1 | had it, in another form | the hold does this without a fixed size. Goose gave both up |
| **Event loop and threads** | | | |
| Everything on the main thread with one core (Rust); accept on a worker (Rust) | 2 | adopted | round two, S1max 1.081 |
| A runtime for each thread (Rust) | 1, 3 | tried without a gain | round three, S1 CPU 1.021 on two cores |
| A new connection goes to the loop with the fewest, or with two fewer (Blood, Goose) | 1, 2, G2 | tried without a gain | round three, with a runtime for each thread. A thread of tokio that sleeps takes tasks from a busy one |
| The poller reports changes (Blood) | 3 | had it | `EPOLLET` for every socket |
| Groups of 16 requests, a look at the next connections (Blood); one processor while it is enough, fewer wake-ups in S4 (Go) | 3, 4 | not practical | tokio decides which task runs next, and where |
| A loop at 90 % of its CPU hands tunnels on (Blood) | 4 | had it | the sleeping thread takes them |
| **One timer that rings before all limits (Rust)** | 4 | adopted | S2 CPU on two cores 0.972 [0.957, 0.985] |
| The loop waits up to 200 µs in its own epoll set (Go) | 5 | not practical | it saves calls through the runtime of Go |
| A new connection wakes one loop (Blood) | 5 | had it | one task accepts |
| `io_uring` (Rust) | 5 | tried without a gain | a toy in round five |
| **Start and build** | | | |
| No Multipath TCP on the listener (Go) | 1 | had it | `strace` |
| Random bytes from the kernel, no watcher thread (Rust, Go) | 2, 3 | adopted | round two, S8 0.643 |
| Loops before other tasks, fewer libraries at the start (Blood) | 6 | not adopted | a count ruled both out for Blood |
| Fat link-time optimisation, level 3 (Rust, Blood, Goose) | 1, G2 | had it | round one |
| A profile for the compiler (Go, Blood, Rust, Goose) | 1, 2, 3, G2 | adopted | round three, S1max 1.039 |

### Answers to the counts

Every line of `counts-before-closing-round.md` where another program needs at least 10 % less than this one did.

| Line | Rust before | Least | Why | What came of it |
| --- | ---: | ---: | --- | --- |
| Instructions, a request of S1max | 5,919 | 5,083 Goose | every answer head was parsed and written anew | tried: the last answer head as a pattern. It was slower |
| Instructions, a request of S1 | 7,384 | 5,452 Goose | two waits for each request, and tokio reads the clock three times around each | the same pattern, without a gain. The waits belong to tokio |
| The same, two cores | 8,946 | 5,476 Goose | the threads of tokio look for each other's tasks | nothing. A runtime for each thread lost its race in round three |
| Instructions, a tunnel | 86,500 | 51,600 Goose | the next lines | 61,500 |
| of these, crypto | 22,200 | 13,600 Go | AES and SHA-1 in plain C in libkrb5 | the token is encrypted by aws-lc, 18,800 instructions less |
| of these, memory | 16,400 | 2,900 Goose | 106 calls of the allocator | 68 calls, and 7,500 instructions |
| of these, the loop | 17,600 | 9,800 Goose | a tunnel passes through three tasks of tokio | nothing. One task for all needs an event loop of its own in place of tokio |
| of these, tokens, log, calls, clocks | 21,800 | 8,900 Goose | the layers of tokio around each call, and its clock | nothing beyond the calls below |
| Bytes cleared, a tunnel | 16,400 | 0 Goose | the first read cleared its buffer | gone |
| `setsockopt`, a tunnel | 10 | 4 Goose | 1 for no delay, 3 for keep-alive, 1 to see how much is unread, 1 against an acknowledgement of its own, 4 for the reset of a broken tunnel | tried: 6, together with the next line. The S2 CPU was 0.998, so they are back. The contract wants the timer for keep-alive within 250 ms, so those can't wait for a quiet tunnel |
| `getsockopt`, `shutdown`, a tunnel | 1, 2 | 0, 1 Goose | asked twice, sent twice | the same |
| `getrandom`, a tunnel | 2 | 1 Goose | libkrb5 drew its own random bytes | 1 |
| `epoll_ctl`, a tunnel | 4 | 2 Go, Goose | tokio takes a socket out of epoll before it closes it | not practical: tokio offers no other way |
| `poll`, a tunnel | 1 | 0 | it replaces an `accept` that finds nobody and costs ten times as much | stays, round five |
| All calls, a tunnel | 44.3 | 31.2 Goose | all of the above | 42.8 |
| Wake-ups of another thread, a tunnel | 3.0 | 0 Goose | a limit that would ring first wakes the thread in `epoll_wait` | the timer that rings before all limits |
| `ioctl` and `getsockopt`, a GiB down | 3,075 | 0 Blood, Goose | the bound for slow clients asks the socket if it is needed | nothing. Three calls of 0.1 µs in 90 µs for a body are below 1 % |
| All calls, a GiB down | 10,473 | 7,677 Goose | the line above | the same |
| KiB for each `splice` | 974 | 501 Blood | pipes of 1 MiB for bodies too | tried: 512 KiB 1.001 [0.992, 1.024] down and 1.011 [0.986, 1.021] up, 256 KiB 0.997 and 1.009. No gain |
| Program memory of an idle tunnel, one core | 897 | 582 Goose | an entry takes 224 bytes, the rest are pages that hold a few long-lived blocks | tried: `malloc_trim` once more, with all tunnels at rest, gives nothing back |
| The same, two cores | 1,385 | 653 Goose | a second heap | nothing |

The page has no line for S4 where another program needs 10 % less in all calls.

### What the review of the closing round found

One review by another model, on the program with the bundle. It found two things, and both are repaired:

| Finding | Belongs to | Repair |
| --- | --- | --- |
| For the SHA-2 types the hash left a copy of each derived key on the stack. The key of a password had this fault before the round | `seal` | the hash writes into a buffer that is wiped. No test can see this, so none was added |
| The test for a quiet proxy also passed with a timer that never stops | `tick` | the test counts how often the threads wait, and an endless loop fails it |

The reviewer computed the constants again, checked the encryption against the four RFCs, and forced the probe to fail for each type.

### Checks of the closing round

With contract v2.3.13: `conform` with one and with two workers, `native`, the whole test suite, `lab check`, `profile.sh check`, the urgent-mark case six times,
tunnel traces with the seeds 18269, 40711 and 52963, and a breaker trace with 7321. All pass, for the program with the bundle and for the one without it.
The breaker trace stopped once for each program with an error of the lab's KDC, while many suites ran side by side. Alone it passed.
