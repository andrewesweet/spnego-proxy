# What made the Blood proxy faster

The [worker design](design.md) describes how to build it. This page records
why each part stayed. The [log](LOG.md#ceiling-experiment-1-january-2027-compact-runs)
covers the checks behind those choices. The full trial diary is in this file
at `a47b4351`. Read it with `git show a47b4351:ports/blood/CEILING.md`.

## What the laptop measured

On one core the judging build served 13% more small requests and opened
41% more tunnels per second than closing Blood. It beat Go and Goose on
both rates. On two cores its tunnel rate was level with Go's within the
uncertainty of the race. Its middle-load tunnel p99 there was 3% higher
than Goose's.

The laptop ran 16 blocks in two sessions with no errors or invalid rows.
Each entry is the median of the ratios of Blood at `a47b4351` to the
named build in the same block. Brackets give 95% intervals for the median
where available. The race used the explicit full-LTO build. Results use
one core unless stated. The load generator limited the two-core S1 maximum
in 12 blocks, so we omit that rate.

S1 serves small HTTP requests. S2 opens a tunnel and exchanges 64 bytes
each way. S3 transfers HTTP bodies and S4 transfers tunnel data. S5 holds
idle tunnels. S6 mixes requests with slow readers. S7 measures overload.

| Rate, higher is better | Closing Blood `d9168012` | Go `cf11a86c` | Goose `0ea03336` |
| --- | ---: | ---: | ---: |
| S1 maximum | 1.13 | 1.09 [1.07, 1.10] | 1.06 [1.04, 1.07] |
| S1 maximum, changing field | 1.14 | 1.09 [1.08, 1.10] | 1.06 [1.06, 1.06] |
| S1 maximum, 512 connections | 1.29 | 1.24 [1.23, 1.26] | 1.10 [1.08, 1.13] |
| S2 maximum | 1.41 | 1.06 [1.05, 1.07] | 1.32 [1.29, 1.35] |
| S2 maximum, two cores | 1.24 | 0.99 [0.97, 1.01] | 1.15 [1.12, 1.17] |
| S3 down, 500 µs round trip | 1.01 | 1.14 [1.13, 1.15] | 1.06 [1.05, 1.07] |
| S7 at twice capacity | 1.32 | — | — |

| Latency, lower is better | Closing Blood | Go | Goose |
| --- | ---: | ---: | ---: |
| S1 middle p50 / p99 | 0.75 / 0.83 | 0.75 / 0.83 | 0.74 / 0.82 |
| S2 middle p50 / p99 | 0.82 / 0.91 | 0.85 / 0.90 | 0.89 / 0.97 [0.94, 0.99] |
| S2 middle p50 / p99, two cores | 0.84 / 0.92 | 0.77 / 0.85 | 0.92 / 1.03 [1.01, 1.07] |
| S2 high p50 / p99 | 0.83 / 0.90 | 0.88 / 0.96 | 0.88 / 0.95 |

The latency intervals apply to p99. Compared with closing Blood, the
worker spent more CPU at light and middle loads and less at saturation.

| CPU per operation relative to closing Blood | Light | Middle | High | Maximum | 500 µs round trip |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1 request | 1.23 | 1.16 | — | 0.88 | 0.90 |
| S2 tunnel | 1.39 | 1.14 | 1.11 | 0.68 | 0.93 |

Local S3, S4 and bulk rates ranged from 0.99 to 1.03 of closing Blood.
S6 peak memory was 0.84 [0.62, 1.19]. Proportional set size was 0.78 per
idle tunnel in S5 and 1.02 for the idle proxy.

In a separate eight-block scouting race the same delayed download reached
1.02 [0.99, 1.03] of closing Blood's rate for 1.02 [1.01, 1.06] times the
CPU per GiB. Against the earlier candidate at `29f36fb7`, the ratios were
1.11 [1.06, 1.21] for rate and 0.85 [0.77, 0.89] for CPU per GiB.

## How close the proxy came to the relays

The [relays](floor/) omit protocol checks, limits, logging, TLS and drain.
Use only trusted peers on private loopback with a disposable KDC. The
forwarding relays use real authentication. The echo endpoint and the
single-thread socket test measure smaller parts. No proxy flag selects a relay.
Build one here with `blood build proxy.floor.splice.main -o splice`.

The following comparisons use the same closing reference across separate
laptop races. Splice uses the same polling model as the worker. Ring and
Edge led the first S1 race but lost elsewhere. We found no firm limit for
p99, p99.9 or spread.

| Load | Relay | Complete trial | Distance |
| --- | ---: | ---: | --- |
| S1 maximum, 16 connections | Splice 1.11 | Checks 1.11 | Level at about 182,000/s |
| S1 maximum, 512 connections | Splice 1.28 | Checks 1.25 | 2.4% more to match |
| S2 maximum | Single 19,500/s | Spring 18,100/s | 7.8% more to match |
| S4 both ways | Splice 0.98 | Tunnel 0.98 | No clear gain |
| S5 memory per idle tunnel | Splice about 384 bytes | Closing 835 bytes | The relay saved 54% |
| S6 peak | Paced 17.7 MiB | Closing 36 MiB | A fixed cap saved half but could stall |
| S7 at twice capacity | Splice 1.29 | Checks 1.24 | 4% more to match |

On the VPS the best S3 relay, Edge, reached 11.28 GiB/s down and 11.01 up.
Closing Blood reached 9.21 and 9.56. The gaps of 22% and 15% need a quieter
machine. On the laptop Blend2 reached 1.04 [0.97, 1.10] of closing Blood
on S3 downloads without delay. We lack a firm two-core limit.

Without a proxy the light and middle S1 medians were 149 and 136 µs.
Blend2 added about 46 and 42 µs. At 500 µs round trip its light S1 and S2
p50 and p99 were 0.997 to 1.000 of closing Blood. The latency gains were local.

On Bravo the kernel took 470,400 of Blend2's 538,600 cycles per short
tunnel. Closing Blood took 596,000 total and Splice 502,500. TCP setup
and close alone took 22.7 µs extra in a separate single-thread socket test
on the VPS. That test includes both peers. See the [call counts](s2max-calls.tsv)
and [kernel measurements](../../docs/plans/port-comparison/kernel-side.md).

## What stayed

Each row names its comparison. Do not add changes measured on different
builds. Rates come from the laptop unless marked otherwise. Counts on
the shared VPS help explain the results. They cannot settle a close race.

| Change | Evidence | Risk and cost |
| --- | --- | --- |
| Accept up to 64 per turn | 1.10 times the one-core tunnel rate of accepting one in the same trial | Medium. A long batch delays other sockets |
| Share with a quiet peer, otherwise take eight locally | The judging build split 192 of 192 bursts evenly, the candidate 191 | Medium. The 30 ms activity estimate can be stale |
| Adapt the wait to arrivals | Awake to closing at middle S1 gave 0.76 median for 1.16 CPU | Medium. Light S1 spread rose to 1.15 |
| Sleep when empty | Rest to candidate used 0.83 [0.78, 0.87] CPU on light S2 with unchanged p50 and p99. Two-core middle S2 used 0.91 [0.88, 0.96] | Low. The first client wakes the worker |
| Pack repeated HTTP into one row per pair | At 512 connections Models reached 1.14 and Dense 1.19 times closing rate | Medium. A 704-byte row and a return to the ordinary session on a miss |
| Check idle servers in groups of 16 | Checks to Blend2 at 512 reached 1.043 [1.03, 1.07]. Polls per request fell from 0.988 to 0.107 under tracing | Medium. A close or stray bytes can follow the check |
| Check for an already open dial and relay small plain transfers in place | The tunnel trial gave 0.93 middle S2 median. Whole made 3.01 epoll changes per tunnel against 4.00 on closing | Medium. Preserve blocked tails and agreement |
| Batch tunnel records, write bytes directly, defer one repeated EOF | Ledger, Quill and Hush reached 1.16, 1.19 and 1.21 times closing S2 rate. A separate write per line cost the relay 18.5 percentage points | Medium. One unfinished batch per worker can be lost on a crash |
| Return all spare pipes on the last close | FEAT-LIMITS-7 passed 30 of 30 runs on Blend2 against 28 on Blend | Low. The next burst opens fresh pipes |
| Use recv, defer upstream probes and reuse the first write buffer | Separate VPS trials cut total instructions per tunnel by 0.4%, 1.7% and 0.7%. At 512 connections recv cut instructions per request by 1.5% | Low. A lasting tunnel still needs probes |
| Hold the upstream buffer at a floor and finish a pacing step across answers | Delayed S3 rate rose 11% against the candidate. See below | Medium. More TCP space per slow reader |
| Full link-time optimisation and a fresh profile | Joined to Whole cut simulated program instructions per tunnel from 80,114 to 68,207 | Low. The profile depends on the link step |

Cache included prefetch as well as the three socket and buffer changes.
Against the candidate it reached 1.02 [1.01, 1.03] for S2, 1.02 [1.00, 1.05]
for S1 and 1.05 [0.99, 1.06] for S1 at 512 connections. Two-core S2 was
1.02 [0.91, 1.06]. These rates cannot be assigned to any one change.

## Why delayed downloads recovered

With 500 µs round trip delay, Spring still matched closing throughput.
Blend fell to 0.94 and used 1.18 times the CPU per GiB. Held alone fell to
0.84 and used 1.32. The worker often finished a reply before its last
acknowledgements arrived. It restarted at 64 KiB on the next reply even
when the client had already caught up.

We ran each build four times in alternating order on the VPS with one worker, 16 connections,
1 MiB replies, an MTU of 1,500 and the same delay. These are medians.
Every hold had a matching release.

| Worker | Mean upstream splice, KiB | Splices per MiB | Empty polls per MiB | Holds per GiB |
| --- | ---: | ---: | ---: | ---: |
| Candidate | 164 | 6.14 | 5.31 | 470 |
| Candidate without active waiting | 131 | 7.68 | 0 | 583 |
| Earlier pipe rule | 148 | 7.00 | 11.28 | 507 |
| No pacing | 287 | 3.51 | 35.93 | 0 |
| Held | 136 | 7.43 | 5.50 | 600 |
| Judging build | 309 | 3.26 | 25.18 | 3.6 |

The compact row never ran. Ordinary receives averaged 16 to 18 KiB.
A repeat reversed the order of Held and the candidate. The extra cost of
the larger buffer alone remains uncertain. With the new pacing rule 99.9%
of replies ended at 512 KiB. Each run made 29 to 32 holds in total.

At 272 KiB the unchanged `early` check timed out five times in twelve.
At 288 and 304 KiB it passed all twelve. Keep 288 KiB. In 20 further
matched runs the judging build passed 19 and closing Blood 15. The one
timeout on the judging build came before shutdown. TCP growth after
release still varies. With 64 slow readers and 30,000 small requests/s
the S6 peak was 26.6 to 29.4 MiB across four VPS runs.

## What went

| Trial | Risk | Result and reason |
| --- | --- | --- |
| Copy, edge-triggered epoll and io_uring relays | Medium | Copy and ring reached 0.22 and 0.15 of closing S4 bandwidth. Ring led S1 at 1.16 but used 5.46 times the idle memory per tunnel. Edge reached 1.13 at 16 connections and 1.32 at 512 but needed extra readiness state |
| Quiet ACKs, deferred accepts, socket reuse and delayed ACKs on dial | High | Quiet gained 2% over Splice on S2 but a split head initially took 40.7 ms. Deferral saved a wait but changed the clock for silent clients. Reuse gained 5% with another socket lifetime to manage. Delaying the dial ACK again saved no segments |
| Group by direction or always poll after a batch | Medium | Group gave 1.04 times Splice's S1 rate. Burst cut the light median 30% for 59% more CPU. Keep event order and adapt the wait |
| Direct, Vector and Packed | Medium | Direct reached 1.01 times closing S1 rate. Vector and Packed used 2,296 and 2,400 simulated instructions per request against Whole's 2,098. Keep only the grouped check |
| Shared shapes and large pages | Medium | Both matched Dense at 1.19 times closing S1 rate at 512. Avoid a shared table and a page policy |
| Trust saved events on reuse | High | 713 lost answers per million against 205 on closing Blood in the same artificial close test. Keep a fresh poll |
| Reuse timers across slot replacements | High | Alarms reached 0.734 of the relay's S2 rate against Whole's 0.728. The extra lifetime rules bought little |
| Send CONNECT before checking writability | Medium | Dash made five sends instead of four on a delayed connection. No clear rate gain over Greedy |
| Hold logs another 5 ms | Medium | About 93% fewer reader switches at 3,000/s. Later logs with no consistent rate gain |
| Give busy tunnels smaller reads | Medium | Share reached 0.465 of its base's S4 download rate and used 2.16 times the CPU per GiB |
| Keep all accepts local | Medium | Short reached 1.02 [0.98, 1.10] of candidate S2 rate on two cores but left 55 of 192 bursts on one worker |
| Leave TCP buffer growth unrestricted | Medium | Flow used four times the candidate's S6 peak with no gain on local S3 or S4 downloads |
| Separate wait scores, prefetch and function order | Low | Two scores gave no clear gain across two loads and both protocols. Prefetch cut total instructions in four of eight pairs. Reordering cut modelled misses 1.4% and reduced code stalls in four of eight pairs |

## Reproduce and check

Use the [release command](README.md#release-build-with-a-profile) with
Blood 0.0.30 and clang 20. At `a47b4351` supply `--lto full` explicitly.
The old contestant command omitted it, leaving 794 stale profile functions
on the VPS. The lab moved from 0.0.28 to 0.0.30 after paired trials found
no clear change on closing Blood or Whole. The corrected lab command
reproduced the full-LTO binary byte for byte with zero stale functions. Training covers six loads.

The full-LTO build passed 363 ordinary tests, nine KDC tests and all 19 available
native checks. FEAT-RULE-67 does not apply. P2 FEAT-AUTH-10 has no native
check. One and two workers each passed 245 wire demands covering 691 cases.
FEAT-RULE-31 passed 50 more runs. The trace judge accepted all 860 scenarios
on seeds 1 and 2 with no exceptions. All ten live checks passed separately.

Under artificial idle closes the candidate lost 927 answers in four million
requests at saturation against 705 on closing Blood. At 40,000/s the counts
were 40 and 75 per million. The server counts matched the successful replies.
The proxy never replayed a request. Network timing can change the result.
