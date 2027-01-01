# How much work can Blood save?

## 1 January 2027, first measurements

The [brief](../../docs/plans/port-comparison/blood-ceiling.md) puts the cost to the whole machine first.
The laptop race is still to come. The figures here are from the shared VPS. They show that a copy costs
dearly on long streams. They cannot settle a close race between event loops.

### What ran

[Five measurement programs](floor/) at `75562b1a`. Run them only in a private network with trusted
peers and a disposable KDC. They accept only numeric IPv4 loopback on both sides. They omit the proxy's
checks, limits, tunnel log, TLS, routing and drain. They expect successful HTTP/1.1 exchanges with CRLF,
one canonical Content-Length where needed, no pipelining and a fresh connection for CONNECT. They have
no place in service. The ordinary entry point makes the same release binary byte for byte as before.

Each worker owns the two sockets of a connection. It takes a token on the first complete head, starts
a non-blocking dial and sends as soon as it can. It uses the proxy's real login and fresh authenticators.
The lab checks distinct tokens and verifies a sample. The relays add Via and Date and keep the body with
the head when both came together. A [test](floor/common_tests.blood) compares their bytes with the proxy
writers for requests, answers and tunnel setup. S2 and S8 therefore include the present cost of authentication.
A worker can wait for the first ticket. All later traffic on an open tunnel is opaque.

| Entry | How it moves bytes |
| --- | --- |
| `copy` | Level-triggered epoll. Read into a buffer per worker and send straight away. Keep only the unsent tail or an incomplete head on the connection. Suspend a source while its destination is full. |
| `splice` | The same loop. Lend a pipe of up to 1 MiB to a long body or a busy tunnel. Give it back empty. Fall back to copying when none is free. |
| `edge` | Start each direction on edge-triggered epoll. Switch it to level after a full read, a hang-up or a move to bulk data. Assumes ordinary TCP without urgent data. |
| `peek` | As `edge`, with a one-byte non-blocking look at the server immediately before sending a request on a used connection. Measures one obligation in isolation. |
| `ring` | One io_uring per worker. Post multishot receives with 128 buffers of 16 KiB, batch sends, recycle buffers and stop a receive when its output backs up. Wait for completions before reusing a slot. No polling thread or silent fallback. |

Build from this directory with Blood 0.0.28 and clang 20. The relays have no profile.

```sh
out=$(mktemp -d)
export BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20
for mode in copy splice edge peek ring; do
    blood build "proxy.floor.$mode.main" -o "$out/$mode" || exit 1
done
blood build proxy.main --pgo use=proxy.profdata -o "$out/base"
```

### Provisional floors

The three columns after the closing proxy are the contenders with common coverage. The floor is the
best relay median in each row. Gap is the change the proxy would need to reach it, as a percentage of
the proxy figure. A negative gap means the proxy already did better in this sample. There is no claim
of a gain. At saturation the same level relay ranged from 89 to 175 thousand requests/s.

| Load | Blood d9168012 | splice | edge | ring | Gap |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1max, thousands/s | 137.0 | 95.6 | 136.7 | 131.4 | −0.2% |
| Changing field, thousands/s | 110.6 | 139.2 | 102.5 | 110.2 | 26% |
| 512 connections, thousands/s | 109.3 | 138.7 | 117.2 | 89.8 | 27% |
| S1, proxy µs/request | 46.3 | 29.7 | 28.6 | 35.8 | 38% |
| Two workers | 31.3 | 29.8 | 36.7 | 35.8 | 5% |
| LAN delay | 15.9 | 15.6 | 16.8 | 17.4 | 2% |
| S1, p50 ms | 0.181 | 0.159 | 0.155 | 0.170 | 14% |
| S1, p99 ms | 1.219 | 0.687 | 0.345 | 0.927 | 72% |
| S2, proxy µs/tunnel | 166 | 151 | 149 | 149 | 10% |
| Two workers | 178 | 151 | 145 | 160 | 19% |
| LAN delay | 160 | 123 | 133 | 168 | 23% |
| S2, p50 ms | 0.378 | 0.370 | 0.390 | 0.384 | 2% |
| S2, p99 ms | 0.866 | 0.797 | 0.879 | 0.768 | 11% |
| S3 down, proxy ms/GiB | 80.4 | 85.6 | 78.3 | 258.9 | 3% |
| S3 up, proxy ms/GiB | 72.8 | 70.5 | 87.2 | 213.7 | 3% |
| S4, proxy ms/GiB | 79.6 | 83.3 | 68.4 | 239.4 | 14% |
| Two workers | 108.9 | 90.4 | 82.0 | 312.8 | 25% |
| Two workers, seconds for 2 GiB | 0.254 | 0.226 | 0.216 | 0.480 | 15% |
| S5, 1,000 idle tunnels, MiB | 7.84 | 7.34 | 7.28 | 11.64 | 7% |
| S5, echo p50 ms | 17.63 | 12.94 | 11.37 | 23.92 | 36% |
| S6, p99 ms | 1.014 | 0.726 | 0.885 | 1.128 | 28% |
| S6, peak MiB | 22.6 | 131.5 | 131.4 | 188.4 | −481% |
| S7, thousands/s at twice saturation | 118.5 | 126.0 | 110.1 | 95.4 | 6% |
| S7, share at twice saturation | 0.816 | 0.824 | 0.919 | 0.767 | 13% |
| S7, recovery ms | 180 | 180 | 180 | 240 | 0% |
| S8, start ms | 4.86 | 5.72 | 5.29 | 5.50 | −9% |

The lab also counts busy CPU across the guest, less time charged to other processes. This includes
the generator, upstream and kernel work. At fixed rates the generator spins, so a change of a few µs
in the proxy is hard to see here. Keep this measure alongside the proxy's own CPU. A drop in either
alone can come from shifting work. For instance the relay saves proxy CPU on upload but the lab spends more.

| Lab CPU | Blood | splice | edge | ring | Gap |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1max, µs/request | 25.3 | 35.9 | 24.5 | 26.5 | 3% |
| Changing field | 30.8 | 26.5 | 30.7 | 30.9 | 14% |
| 512 connections | 31.8 | 27.3 | 30.0 | 35.5 | 14% |
| S1, µs/request | 450 | 347 | 347 | 428 | 23% |
| Two workers | 367 | 344 | 522 | 356 | 6% |
| LAN delay | 444 | 372 | 417 | 478 | 16% |
| S2, µs/tunnel | 2444 | 2444 | 2500 | 2389 | 2% |
| Two workers | 2611 | 2444 | 2222 | 2333 | 15% |
| LAN delay | 2722 | 2278 | 2667 | 2778 | 16% |
| S3 down, ms/GiB | 338 | 344 | 294 | 564 | 13% |
| S3 up, ms/GiB | 287 | 307 | 353 | 434 | −7% |
| S4, ms/GiB | 250 | 265 | 230 | 415 | 8% |
| Two workers | 315 | 290 | 290 | 520 | 8% |

One worker unless marked, in a private network, `lab bench -quick -rate-s1 3000 -rate-s2 300`, generator
CPUs 4–7 and upstream 1 and 3. S1max, S2, S3 and S4 have three ordinary blocks each. S1, S6 and the two
S1max variants have two usable blocks each. All other rows have one. S5 ran at full length. The LAN
round trip was 500 µs. S7 sets a different rate per program. The first S7 rehearsal with two generator
CPUs hit the helper limit. The figures above omit discarded and invalid rows.

The two controls ran once. Copy alone cost 184, 155 and
198 proxy ms/GiB in S3 down, S3 up and S4, with 446, 380 and 470 for the lab. In S1max copy served
141 thousand/s and peek 89 thousand/s. The level loop in that block also served 89 thousand/s.
A single block says little about the cost of the look. The high S6 peaks include TCP buffers.
The relays lack the proxy's pacing of slow clients. The ring also kept 42.9 MiB after the S5 echoes,
against 7.3 for edge. Neither behaviour is a proposal for the proxy.

### Where to look first

1. TCP delivery and waking the other end. The [older kernel counts](../../docs/plans/port-comparison/kernel-counts.md)
   put 44,900 instructions in the kernel at saturation, 67,300 at a fixed rate and 361,000 for a new
   tunnel on one core. They charge loopback delivery to the sender. These figures come from another
   processor and build. They do not measure a gain here.
2. Event dispatch, buffer ownership and repeated state changes. The [earlier breakdown](../../docs/plans/port-comparison/counts-before-closing-round.md)
   puts 5,018 instructions into the loop for S1 against 1,983 in the heads. For S2 the loop and memory
   together took 43,300. Setup has since got cheaper.
3. Authentication on a new tunnel. The relay still needs the ticket and a fresh token. On S1max that
   work has already finished. Sharing a server connection between clients would change the contract.
4. Framing and copying. Moving bulk data through the program costs much more than splicing. Changing
   the pipe size alone already lost its case in the closing race.

A fresh Callgrind estimate on the VPS gave 10,817 instructions per S1 request in the closing proxy and
6,443 in the first level relay. S2 gave 88,248 and 49,537. These are slopes. Subtract the counts of
two five-second runs with the same startup, 3,000 from 10,000 requests and 300 from 1,000 tunnels,
and divide by the extra work items. The rate changes with the count, so waits can change too. This
was before the relay moved Content-Length into the same position as the proxy. The numbers cover
program instructions only. They leave about 4,400 and 38,700 to investigate respectively.

### Rival designs

| Idea | Size or evidence so far | Risk | Decision |
| --- | --- | --- | --- |
| Pipes for bulk, copy the first short piece | Large, over twice the proxy cost to copy in S4 | Low | Keep as the control |
| A compact loop for repeated exchanges | Up to the measured gap in dispatch and buffers | Medium | Started on `compete/blood-ceiling-direct` |
| Edge-triggered sockets with explicit urgent and end events | 1.8% in an earlier, incomplete trial | High | Compare with level triggering. A short read alone cannot establish that the socket is empty |
| A bounded set of head patterns per loop | Unknown at 512 connections | Medium | Compare at 64 and 512. Recheck all variable fields and keep client-specific output private |
| Submit work in batches through io_uring | High copy cost on bulk. Small requests unsettled | High | Scout on the laptop. Any complete design needs a path for hosts without the ring |
| Eager send after dial and a small tunnel record | About 39,000 program instructions between proxy and relay in S2, including other changes | Medium | Compare against the present dial and full session |
| Adaptive use of a second loop | Unknown | Medium | Compare fixed rate and burst latency before changing how loops take clients |
| Earlier readiness report instead of a fresh server check | 3.6% in the closing filter | High | Rejected under STD-I3 |
| Wider pipes alone, link-time optimisation, first read at accept | No reliable clock gain in the closing round | Low | Leave out as separate changes |

The direct design keeps one owner per pair. A complete repeated request should go from the read to
pattern matching, a fresh check of the idle server and a send in one turn. Reuse the same protocol
transitions on the ordinary path. Hand it any partial message, blocked write, change of route or
unusual framing with all remaining bytes and the original deadline. A completed answer can use
the same short path in reverse. Keep spare buffers with the worker until a connection has to wait.

The rival ring design gives the kernel the receive buffers. A completion carries the side and a
connection identity. A send owns its bytes until it completes. Stop reads before the per-direction
limit, reserve room for completions already on the way and retire the identity only after all of them
arrive. Idle server data must remain distinguishable from a reply. This last point and the cost of
back-pressure are open questions for a full proxy.
