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

The lines are those of the port without its tests and lock files. All eight ideas were written in the
first 27 minutes of the round, before most of the races, so the time to write each one is not known.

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

@@FIN2@@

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
