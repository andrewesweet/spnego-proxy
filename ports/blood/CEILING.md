# How fast can Blood serve a request?

[Final worker](#the-combined-worker-for-judging) · [Cache](#the-release-build-of-cache) · [Function order](#one-trial-of-tunnel-function-order) · [Held](#holding-the-server-buffer-at-a-floor) · [Short](#short-local-admission) · [Flow](#flow-and-the-receive-buffer) · [Bravo tunnel counts](#short-tunnels-on-bravo) · [Candidate](#the-combined-candidate) · [Night race](#night-race-on-one-core) · [Greedy admission](#greedy-admission-1-january-2027) · [Short tunnels and bulk](#short-tunnels-at-saturation-1-january-2027) · [Bravo and reuse](#what-the-counts-on-bravo-change) · [What to race](#which-to-race) · [Latest comparisons](#second-laptop-race-1-january-2027) · [First laptop race](#how-much-the-first-relays-gained-on-the-laptop) · [Latency](#what-the-proxy-adds) · [Saturation](#saturation) · [Rival designs](#designs-for-the-next-comparison-in-order)

## 1 January 2027, first measurements

The revised [brief](../../docs/plans/port-comparison/blood-ceiling.md) puts throughput, latency and variation first.
The first measurements below are from the shared VPS. They show that a copy costs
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

### First sample, before the change of goal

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
CPUs 4–7 and upstream 1 and 3. S1max, S2, S3 and S4 have three ordinary blocks each. S1 and the two
S1max variants have two usable blocks each. All other rows have one. S5 ran at full length. The LAN
round trip was 500 µs. S7 sets a different rate per program. The first S7 rehearsal with two generator
CPUs hit the helper limit. The figures above omit discarded and invalid rows.

The two controls ran once. Copy alone cost 184, 155 and
198 proxy ms/GiB in S3 down, S3 up and S4, with 446, 380 and 470 for the lab. In S1max copy served
141 thousand/s and peek 89 thousand/s. The level loop in that block also served 89 thousand/s.
A single block says little about the cost of the look. The high S6 peaks include TCP buffers.
Those five relays lack the proxy's pacing of slow clients. The ring also kept 42.9 MiB after the S5 echoes,
against 7.3 for edge. Neither behaviour is a proposal for the proxy.

### Where the CPU time goes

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

## 1 January 2027, second set of experiments

What matters first is what reaches the client. A saving in CPU at a fixed rate can wait unless
it also improves latency. Four blocks on the laptop will be more useful than close times on the VPS.

### New controls

Build these as above with the names in the first column. Each starts from the level relay with
pipes. All share the same restrictions on traffic and use.

| Entry | Question | First evidence | Risk outside the experiment |
| --- | --- | --- | --- |
| `burst` | Can the loop catch a reply without going to sleep? | Try zero-time waits for up to 60 µs after a non-empty batch. Sleep normally thereafter | Medium, CPU while busy |
| `group` | Does the next process get more work per wake-up? | At eight or more events, handle one direction then the other. Alternate which goes first. Try the next wait without blocking | Medium, longer queues |
| `quiet` | Can the first reply carry an ACK? | One less segment per tunnel. Ask for a prompt ACK on a partial head | High, other small writes may wait longer |
| `deferred` | Can a worker start with bytes ready? | One less wait per tunnel with TCP_DEFER_ACCEPT and a read at accept | High, changes when the clock starts for silent clients |
| `recycle` | Can a worker use a socket again after both ends close? | 12 socket calls in 300 tunnels including startup | High, requires a fully closed socket and a fresh handshake |
| `delay` | Can the first upload carry an ACK of the server reply? | No change in segment count. Leave out | Medium |
| `paced` | What does a slow client cost with limited room? | 16.3 MiB peak in S6 | High for general use, the fixed bound has no escape for a stalled exchange |

The paced relay holds the server receive buffer and limits the unsent client queue and each pipe
transfer to 64 KiB on long answers. It leaves the bound in force for that connection. Two quick S6
runs with 3,000 requests/s gave the following medians. The unpaced relays do not give a limit here.

| S6 | Blood | Goose | Paced |
| --- | ---: | ---: | ---: |
| p99 ms | 1.005 | 1.667 | 1.400 |
| Peak MiB | 22.6 | 23.8 | 16.3 |

The Linux 6.6 [event loop](https://github.com/torvalds/linux/blob/v6.6/fs/eventpoll.c#L1746)
puts a level-triggered socket back on the ready list to check again. A wake-up also depends on
whether the poller is asleep. On the [TCP receive path](https://github.com/torvalds/linux/blob/v6.6/net/ipv4/tcp_input.c#L6346)
the connecting end can hold its handshake ACK for the first data. Blood already asks for this.
The first data from the peer can then trigger a fresh ACK. The quiet relay also sets TCP_QUICKACK
to zero on the listener. The second setting on the dialling socket in the delay relay paid nothing.

Across 600 tunnels the change in the private network's TCP OutSegs was 12,149 for Blood, 13,351
for Goose, 12,148 for splice, 12,149 for delay and recycle, and 11,549 for quiet. The small common
overhead includes startup and the lab. Counting a call to close a socket as free would miss the
packets and the work of the peer. Recycle asks TCP_INFO for TCP_CLOSE after both ends finish,
removes the watch and disconnects the socket with AF_UNSPEC. Only one such socket waits per worker.
It still makes a new TCP connection, with a new authenticator, after the next request arrives.

The original quiet relay was poor for a client using Nagle. With two writes 100 µs apart for
the CONNECT head, the median wait for success was 40.7 ms. The revised relay asks for an
immediate ACK on incomplete client heads. The median fell to 138 µs against 134 µs for splice.
Omit the first pair and alternate Nagle off and on. There were 14 samples per setting for
each control and 28 for the revision. In two further runs with whole heads and the private
echo server, quiet sent 11,430 segments against 12,030 for splice over 600 tunnels each time.
Test a slow server and short bodies before using this in a proxy.

### Taking parts away

Build `proxy.floor.cost.main` as `cost`. Run with `unshare -rn sh -c 'ip link set lo up && ./cost'`.
A single thread plays client, relay and server on loopback. Nothing sleeps between the sends and reads.
It uses fixed lengths in the order of the small exchange and of CONNECT followed by a 64-byte echo.
This measures the effect of removing waits, then the readiness queue, then the two handshakes and
closes. Keeping the two connections across tunnels is only a way to count the work they cost.
The program has no HTTP checks or authentication. Each line gives round, tunnel, watches,
fresh connections and thread CPU in ns per exchange.

| Median of five sets of 1,000, µs | No readiness queue | With watches and zero-time waits |
| --- | ---: | ---: |
| Small request | 5.92 | 6.28 |
| Setup and echo bytes, both connections kept | 11.49 | 12.26 |
| Same bytes, both connections new | 34.16 | 36.69 |

These numbers include all three roles on one CPU. They cannot be subtracted from the proxy CPU
in a multi-process race. The two connections cost about twice as much as all eight data transfers
in this model. The real client and server each need their own TCP lifetime.

### What the proxy adds

Two separate experiments use the lab's own load generator outside the bench runner. This gives
access to p99.9. Each row is a single second on the shared VPS. Use the same CPU sets as before.
The proxy starts afresh for each binary. The load rises within a run. At the lightest tunnel rate
there are just 300 observations, so p99.9 is the maximum. All requests in the fixed-rate samples
below succeeded. The spreads are p99 less p50.

For S1 use the lab upstream with 64 persistent connections, one warm-up per connection, a
1,024-byte body and the generator's direct token option for the run without a proxy. For S2 build
`proxy.floor.echo.main`, and use the loopback address that it prints as the target or the upstream.
It accepts CONNECT and echoes bytes to the caller. It dials nobody. It expects short writes to fit,
ignores authentication and is only for the private network. Use 64 workers and a 64-byte echo.
This keeps the server the same within each comparison. The proxy still obtains a token.

| Load per second | Through | p50 µs | p99 µs | p99.9 µs | Spread µs |
| --- | --- | ---: | ---: | ---: | ---: |
| S1 3000 | Without proxy | 108 | 415 | 2367 | 306 |
| S1 3000 | Blood | 151 | 273 | 580 | 122 |
| S1 3000 | burst | 165 | 341 | 596 | 176 |
| S1 3000 | splice | 120 | 240 | 592 | 121 |
| S1 30000 | Without proxy | 72 | 128 | 429 | 56 |
| S1 30000 | Blood | 89 | 141 | 273 | 52 |
| S1 30000 | burst | 91 | 154 | 318 | 63 |
| S1 30000 | splice | 93 | 149 | 821 | 56 |
| S1 65000 | Without proxy | 60 | 128 | 486 | 68 |
| S1 65000 | Blood | 79 | 3056 | 6078 | 2977 |
| S1 65000 | burst | 84 | 329 | 645 | 245 |
| S1 65000 | splice | 90 | 694 | 1372 | 604 |
| S2 300 | Without proxy | 185 | 435 | 608 | 250 |
| S2 300 | Blood | 323 | 768 | 6799 | 445 |
| S2 300 | burst | 275 | 61735 | 71565 | 61459 |
| S2 300 | splice | 304 | 2068 | 7651 | 1764 |
| S2 4000 | Without proxy | 146 | 236 | 476 | 90 |
| S2 4000 | Blood | 187 | 364 | 621 | 177 |
| S2 4000 | burst | 177 | 345 | 678 | 168 |
| S2 4000 | splice | 185 | 431 | 883 | 246 |
| S2 9000 | Without proxy | 175 | 290 | 1069 | 115 |
| S2 9000 | Blood | 242 | 431 | 723 | 189 |
| S2 9000 | burst | 200 | 337 | 752 | 137 |
| S2 9000 | splice | 209 | 316 | 415 | 107 |

At the three rates the difference in p50 between Blood and no proxy is 43, 17 and 19 µs for
a request, and 138, 41 and 68 µs for a tunnel. Against the faster relay in each row, Blood's
p50 is 31, −2 and −5 µs higher for a request, and 47, 10 and 42 µs higher for a tunnel.
At low load burst caught the median tunnel quickly and lost badly in the tail. A few rows
even show a smaller tail through the proxy than without it. Repeat before drawing conclusions.

Three more one-second runs at 300 tunnels/s gave burst a p99 of 0.85, 1.70 and 0.76 ms.
Blood gave 2.22, 0.73 and 0.82 ms. The earlier 62 ms tail remains unexplained.

### Saturation

For small requests, three one-second closed runs with 64 clients per binary and core count.
For tunnels, a single one-second offer of 40,000 per second to 64 workers with one queue
place each. Count successes including the final drain. Every worker can end with at most
one active and one queued, so drain can add at most 128. Many arrivals found no place.
No sent request failed. The tunnel figures measure overload, ahead of a closed test in the lab.

| Thousands per second | Blood | splice | burst | direct | hot | tunnel | Blood to best relay |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Requests, one core | 107.0 | 94.5 | 130.2 | 91.0 | 100.1 | 109.6 | +22% |
| Requests, two cores | 174.2 | 156.1 | 161.8 | 167.3 | 161.5 | 172.8 | −7% |
| Tunnels, one core | 14.5 | 19.2 | 20.1 | 14.6 | 17.1 | 17.0 | +39% |
| Tunnels, two cores | 18.2 | 24.2 | 17.3 | 23.5 | 27.6 | 15.9 | +33% |

Here `direct` is a proxy design. All three prototypes still used the closing profile for these
counts and times. A new profile goes into each scouting build. One burst run ranged from
119 to 234 thousand requests/s across its three seconds. The table cannot choose the winner.

Two cores gave Blood 1.63 times as many requests and 1.26 times as many tunnels. Across
the three request runs the two busiest threads took 2.83 and 2.77 CPU seconds. On tunnels
they took 0.90 and 0.89. One idle worker cannot explain the shortfall. On the other hand
the level relay had 0.68 and 1.01 in one request run. Look next at how the two workers
share the listener, sync on admission, and wait for the other processes.

To separate work shared in the proxy from work shared elsewhere, run two generators with
32 clients each. Pin the generators to two CPUs each, the proxy to one or two and the server
to two. Keep all eight assignments distinct. When splitting a process give each half one CPU
and its own listener. The table gives median total requests per second in thousands, across
three one-second runs of each arrangement. Every request succeeded.

| Proxy | One worker | Two workers | Two proxies | Two proxies and two servers |
| --- | ---: | ---: | ---: | ---: |
| Blood | 92.8 | 164.2 | 159.0 | 184.4 |
| hot | 106.5 | 152.6 | 172.3 | 193.5 |

With one shared server and no proxy, the two sets of three runs gave 188.6 and 222.6.
Even two independent proxies reached only 1.71 and 1.62 times their single-worker rates
against the shared server. Splitting the server too gave 1.99 and 1.82. The spread between
the two identical controls is large. Check the upstream on the race machine before attributing
the whole shortfall to coordination between workers.

For bulk transfers, use the three earlier blocks with common coverage and the same two-core
sample as above. This is the data rate that went with those CPU numbers.

| GiB/s | Blood | splice | edge | ring | Blood to best relay |
| --- | ---: | ---: | ---: | ---: | ---: |
| S3 down | 9.21 | 10.04 | 11.28 | 3.88 | +22% |
| S3 up | 9.56 | 10.23 | 11.01 | 4.69 | +15% |
| S4 | 9.39 | 9.15 | 10.54 | 3.51 | +12% |
| S4, two cores | 7.88 | 8.83 | 9.27 | 4.17 | +18% |

### What changes with 512 connections?

S7 counts goodput at twice each program's own 64-client saturation rate. The fraction it
retains of its best step is a separate measure. In two short runs of Blood and Goose, 510 or
511 of the 512 clients were waiting for a reply at the end of the double load. The rest had
unread replies or a request still to send. The gap changed sign between runs. Check both the
absolute rates and the fraction, and compare with S1max at 512, which has no arrival queue.

Callgrind shows a reason to compare the memory touched on each exchange. Subtract a short
S1max run from a long one with the same connection count, and divide by extra successes.
Use a simulated 256 KiB last cache, eight ways, 64-byte lines. These are counts in the
program alone. A real cache also carries kernel data.

| Program | Instructions, 64 | Instructions, 512 | Data misses, 64 | Data misses, 512 |
| --- | ---: | ---: | ---: | ---: |
| Blood | 7,767 | 7,790 | 2.8 | 61.1 |
| Goose | 5,020 | 5,012 | < 0.1 | 34.6 |
| First direct change | 6,982 | 6,979 | 2.8 | 57.3 |
| direct | | 5,111 | | 56.3 |
| hot | | 2,400 | | 30.8 |

A first compact record held exact heads. It missed on the changing path even in the ordinary
workload. It took about 9,800 instructions. Reusing the checked patterns with gaps brought it
below Goose's count. The effect on throughput needs the race. A trace of Blood at 512 showed
1,543 changes to the poller for 13,336 requests, mostly at startup. The loop already leaves
the client watch in place until the client sends early.

At 512 connections the simulated read misses were 55.3 for Blood, 33.6 for Goose, 53.1 for
direct and 30.4 for hot. The rest were write misses. Direct cut the instruction count to
about Goose's but still read almost as many cold lines as Blood. Comparing direct with hot
at 64 and 512 clients should help separate the effect of this extra traffic from the cost of
the code itself. The simulation alone cannot explain Goose's lead in S7.

### Designs for the next comparison, in order

| Design | Question for the race | Evidence and risk |
| --- | --- | --- |
| `hot` | Can a smaller record raise saturation and cut the queue in S7? | About half the data misses at 512. High risk on return to the ordinary session |
| `active` | Can waiting briefly for a reply shorten light and middle latency? | About 3–4 µs less to wake in the burst probe. Medium risk of a longer tail |
| `tunnel` | How fast can a new tunnel open and pass its first bytes? | One less wait on a completed local handshake. Medium risk on a blocked transfer |
| `direct` | How much can the ordinary state machine save on complete exchanges? | About a third fewer instructions at 512. Medium risk on partial replies |
| `burst`, `group` | Can a short active wait or changing the order of service reduce the spread? | The long tail of burst needs another machine. Medium risk |
| `paced`, `quiet`, `recycle`, `deferred` | Does the smaller queue, saved packet, socket or wake-up help users? | See the controls above. CPU or memory alone comes later |

In hot, leave the session at a request boundary. Keep the two socket identities, time, direction,
length and counters in a table indexed by slot. A complete repeated message uses the patterns
of this connection and two buffers of the worker. Check the gaps, check the idle server before
the send, and copy the new body. For each request set the answer deadline, and for each answer
the next request deadline. On a different event, partial message or blocked write, restore the
session with its counters and the original time. Hand it all the remaining bytes. The table
owns no connection or credential.

Active uses hot and waits only for replies on those connections. On sending a request,
allow twice the recent mean reply time from the start of the batch, up to 50 µs. Stop
at the next timer or after 96 empty polls. A mean above 100 µs turns the wait off.
Exclude time in empty polls from the estimate of spare capacity used when moving tunnels.

To check that the proxy rests, send 120 requests over eight connections, open 64 tunnels,
and measure the next 30 seconds from one second after the generator starts opening them.
Check that all 64 are open before measuring, and that each answers a probe afterwards.
All six runs passed. Sum the first column of schedstat over all threads of the proxy at
both ends of this interval. Each row is one sample per build with the closing profile.
The differences are too small to rank. None kept a worker polling throughout the hold.

| CPU in 30 idle seconds, ms | Blood | hot | active |
| --- | ---: | ---: | ---: |
| One worker | 0.95 | 1.31 | 1.12 |
| Two workers | 1.98 | 1.46 | 1.21 |

In tunnel, keep admission, authentication and the decision to enter the tunnel in the normal
loop. When the request itself started a plain upstream dial, take a writable result immediately
if it is unambiguous and in time. Keep a plain open tunnel in a transfer loop until a direction
blocks, ends, fails or becomes busy enough for a pipe. The destination keeps any tail. Its
slot still counts the bytes and holds the idle clock. Direct keeps the design described above.

### Where a ready socket waits

The probes on `compete/blood-ceiling-ages` at `7d016eeb` ask Linux to timestamp incoming data.
The first interval ends when the worker gets its events. It includes a wake-up if the worker
slept, or the end of the last batch if the worker was busy. The second runs from that return
until the worker starts the read. The last three columns measure the sum on each read.
The medians of the two parts need not add to the median of the sum.

| S1 rate | Relay | Median ready | Before return, p50 µs | Within batch, p50 µs | Total p50 µs | p99 µs | p99.9 µs |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3,000 | splice | 1 | 10.2 | 0.1 | 10.2 | 37.7 | 127 |
| 3,000 | burst | 1 | 6.3 | 0.1 | 6.4 | 43.9 | 104 |
| 30,000 | splice | 1 | 5.4 | < 0.1 | 6.0 | 25.3 | 58 |
| 30,000 | burst | 1 | 2.7 | 0.1 | 2.8 | 27.3 | 154 |
| 65,000 | splice | 2 | 3.4 | < 0.1 | 4.1 | 56.3 | 181 |
| 65,000 | burst | 2 | 7.0 | 0.1 | 10.4 | 715.1 | 1,006 |
| Saturated | splice | 61 | 143.2 | 122.5 | 270.0 | 501.8 | 665 |
| Saturated | burst | 61 | 119.8 | 103.0 | 229.8 | 347.8 | 468 |
| Saturated | group | 54 | 104.9 | 84.9 | 200.1 | 487.4 | 655 |

One two-second run each, 64 clients, one core, both directions, omit the first 128 observations.
The probe adds a copy and writes its samples in blocks. The service position in group originally
counted skipped events too. The table uses elapsed time and batch size, which were unaffected.
At light load there is usually nobody ahead in the batch. At saturation the worker spends almost
half the wait serving earlier events. Changing the order alone can move that delay between clients.
A faster turn can shorten it for everyone.

### Scouting builds

Each proxy has a branch named `compete/blood-ceiling-` followed by its name below.
Build from this directory in that checkout, with `out` an absolute directory and
`name` the name in the first column.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.main --pgo use=proxy.profdata -o "$out/$name"
```

| Proxy | Commit | Blood tests | KDC tests |
| --- | --- | ---: | ---: |
| hot | `195c7c34` | 328 | 9 |
| active | `26050ef3` | 329 | 9 |
| direct | `c398fb43` | 327 | 9 |
| tunnel | `e5dcb5b4` | 327 | 9 |

The nine KDC tests run separately. Each branch passed check and lint. All four passed the
245 wire requirements with one worker using the closing profile. Hot and active passed them
with two workers as well. The 21 native requirements are outside this check. These are
experiments. Full checks on the final builds come later.

Each profile covers S1max, 512 connections, changing fields, S2, S3 and S4. The last three
training jobs shared one booking of the lab. For those jobs the profile script used the
same prebuilt lab program in a fresh private network for each load. Each proxy built twice
with no stale functions. The two binaries of each were identical. With each trained binary
on one and two workers, the generator completed 1,000 requests, 75 new tunnels and a 16 MiB
transfer each way across four tunnels. No arrival was missed. These short runs check the
builds only.

## How much the first relays gained on the laptop

Four blocks, no invalid rows. Blood is the closing build `d9168012`, Goose is
`0ea03336`. The relays are from `5919ec35`. The last six columns are medians
of ratios to Blood within each block. Read a difference below about 3 % as
unresolved. The tail varied more between blocks than between programs.

| Measure | Blood | Goose | copy | splice | edge | peek | ring |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| S1max, thousands/s | 164.4 | 1.07 | 1.12 | 1.10 | 1.13 | 1.10 | 1.16 |
| S1max, changing field | 164.4 | 1.05 | 1.11 | 1.11 | 1.11 | 1.08 | 1.15 |
| S1max, 512 connections | 89.7 | 1.18 | 1.28 | 1.30 | 1.32 | 1.27 | 1.30 |
| S7 goodput at twice saturation, thousands/s | 91.2 | 1.18 | 1.28 | 1.29 | 1.28 | 1.26 | 1.23 |
| S1 median, ms | 0.184 | 0.99 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| S2 median, ms | 0.416 | 0.96 | 0.99 | 0.99 | 1.00 | 1.00 | 1.00 |
| S2 median, two cores, ms | 0.409 | 0.94 | 0.93 | 0.93 | 0.92 | 0.92 | 0.96 |
| S4 GiB/s | 13.2 | 1.03 | 0.22 | 0.98 | 0.99 | 1.00 | 0.15 |
| S4 time, two cores, s | 3.51 | 1.01 | 5.57 | 1.18 | 1.40 | 1.40 | 9.16 |
| S1 CPU, µs | 38.4 | 0.94 | 0.98 | 0.97 | 0.97 | 0.98 | 0.98 |
| S1 CPU, LAN delay, µs | 18.3 | 0.86 | 0.94 | 0.93 | 0.92 | 0.94 | 0.95 |
| S2 CPU, µs | 158 | 0.92 | 0.83 | 0.85 | 0.86 | 0.87 | 0.83 |
| S2 CPU, LAN delay, µs | 110 | 0.89 | 0.78 | 0.78 | 0.79 | 0.79 | 0.77 |
| S4 CPU, ms/GiB | 74.6 | 0.97 | 4.59 | 1.02 | 1.01 | 1.00 | 6.67 |
| S5 idle tunnel, PSS in bytes | 835 | 0.62 | 0.46 | 0.46 | 0.46 | 0.46 | 5.46 |

At 512 connections the best relay served 32 % more requests. Under overload
the gain was 29 %. Goose gained 18 % on both. At 16 connections the ring
gained 16 %, against 13 % for edge. It fell behind under overload and spent
over five times the memory of Blood on idle tunnels. Keep the compact loop
first. A ring for small requests alone comes after it.

The median time for a light request hardly moved. Goose used less CPU here
than every relay, especially with LAN delay. It also set the lowest median
for a new tunnel on one core. The fastest relay saved 8 % of the median for
a tunnel on two cores. Splice reached Blood's bulk rate on one core within
the noise but took 18 % longer on two. Keep the proxy's placement of tunnels.
There is no reliable laptop limit yet for the tails, tunnel rate or spread.

### How often each worker sleeps

With 64 connections, one worker and 3,000 S1 requests/s on the VPS, Goose and
splice each slept about twice per request. Neither saved a recurring read.
One wake usually serves the client and the other the server.

| Per completed request | Goose | splice |
| --- | ---: | ---: |
| Voluntary switches, median | 1.961 | 1.957 |
| Range of three runs | 1.897–1.986 | 1.948–1.991 |
| Waits on epoll | 1.984 | 1.978 |
| Receive calls | 2.015 | 2.014 |
| Receive errors | 0.0037 | 0 |

For switches sum voluntary context switches over the threads in procfs,
before and after four seconds without tracing. This estimates wakes, including
any of the other threads. The traces were separate six-second runs. Use
`strace -f -c --seccomp-bpf` on waits alone, then on receives and poll.
Both include start, one warm-up per connection and close. Count all 67
receive errors in Goose as empty reads for an upper bound on would-block
calls. Splice had 36,256 receives for 18,000 requests, consistent with two
per request and two at each end of each connection. All arrivals succeeded.
Tracing changes the timing. At 2,000/s under Callgrind, subtraction of
equal starts and closes gives two receives each and 1.67 and 1.68 waits.

This points to work per wake. Check it on Bravo. Goose calls epoll_wait.
Splice goes through the task pool and the cancellation checks of Poll.wait,
then epoll_pwait2. The first relay also lacked a profile. Its code reached
45 pages in the fixed-rate count below, against ten for Goose.

#### Separate the extra work of a wait

Repeat at 400/s so runs under Callgrind have time to sleep after each
message. Subtract one second from six and divide by 2,000. Count calls
to epoll_wait for Goose and the syscall wrapper for Blood. The latter
includes any other uses of that wrapper. The separate traces at 3,000/s
above count just epoll waits.

| Program | Waits at 400/s | Instructions at 400/s | Waits at saturation | Instructions at saturation |
| --- | ---: | ---: | ---: | ---: |
| Goose | 2.000 | 4,959 | 0.032 | 4,978 |
| splice | 2.002 | 6,738 | 0.032 | 3,797 |
| trained | 1.931 | 4,759 | 0.051 | 3,206 |
| whole | 2.005 | 4,277 | 0.032 | 2,098 |

At 400/s the difference between splice and Goose is about 1,780
instructions with the same number of waits. In splice, functions in the
task and runtime libraries and the system wait account for about 2,840
instructions at 400/s and 110 at saturation. The search for fields, the
end of the head and the changes to the envelope cost about 2,010 in both
runs. These are estimates from symbol offsets. A build with symbols had
the same text length and sequence of instruction names.

The first splice relay had neither a profile nor full link-time optimisation.
Give it both and it uses about 2,000 fewer instructions at 400/s. At 2,000/s
the two builds have 1.684 and 1.690 waits per request, but the trained one
reaches just 13 pages against 45. The remaining question is what this saves
in cycles in the program and kernel together.

Use `compete/blood-ceiling-trained` at `2e041876` for this comparison.
Its relay source is identical to `5919ec35`. Only the collector asked
LLVM to flush the counts before the relay's immediate exit. Train on
S1 for two seconds at 3,000/s and two at saturation. For measurement
use the original code with the resulting profile.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.floor.splice.main --lto full --pgo use=floor/splice.profdata -o "$out/trained"
```

### What changes the code that runs

All counts below are for the program alone, including its libraries. Repeat
S1 with 64 clients at saturation and at 2,000/s. For S2 use 64 workers at
150/s. After a warm-up, subtract a one-second run from four seconds and
divide by the extra completions. Callgrind models a 32 KiB instruction
cache with eight ways and 64 byte lines. A page is a 4 KiB page of the
executable with at least half an instruction per completion on average.
The simulation leaves out code fetched by the kernel. Small differences
around zero come from subtraction. These are **not** the hardware L2 misses
in the [cycle counts](../../docs/plans/port-comparison/cycle-counts.md).

Each group gives instructions, simulated instruction misses and pages.
The different numbers of waits in a simulated run affect the fixed rates.

| Design | S1max | S1 | S2 |
| --- | ---: | ---: | ---: |
| Closing Blood | 7,800 / <5 / 37 | 10,888 / 128 / 32 | 86,777 / 2,107 / 63 |
| Goose | 4,978 / <5 / 10 | 5,182 / <5 / 10 | 52,528 / 1,256 / 50 |
| splice | 3,797 / <5 / 45 | 6,253 / 18 / 45 | 50,442 / 868 / 83 |
| trained | 3,206 / <5 / 14 | 4,580 / <5 / 13 | 40,681 / 865 / 30 |
| direct | 4,720 / <5 / 28 | 7,558 / 60 / 24 | 87,104 / 2,097 / 75 |
| hot | 2,258 / <5 / 19 | 5,202 / <5 / 17 | 86,878 / 2,193 / 65 |
| active | 2,270 / <5 / 17 | 5,742 / <5 / 14 | 87,990 / 2,201 / 69 |
| tunnel | 7,788 / <5 / 35 | 9,237 / 35 / 38 | 79,770 / 2,059 / 64 |
| direct, whole program | 3,658 / <5 / 18 | 6,003 / <5 / 19 | 74,771 / 1,870 / 53 |
| hot, whole program | 2,082 / <5 / 13 | 4,162 / <5 / 13 | 74,163 / 1,966 / 49 |
| active, whole program | 2,130 / <5 / 10 | 4,527 / <5 / 15 | 74,323 / 1,966 / 46 |
| tunnel, whole program | 5,476 / <5 / 21 | 8,081 / 14 / 21 | 69,777 / 1,869 / 42 |
| joined | 2,251 / <5 / 15 | 4,415 / <5 / 19 | 80,114 / 2,072 / 69 |
| whole | 2,098 / <5 / 13 | 4,030 / <5 / 10 | 68,207 / 1,886 / 51 |
| vector, whole program | 2,296 / <5 / 15 | 4,455 / <5 / 16 | 69,255 / 1,917 / 50 |
| packed, whole program | 2,400 / <5 / 15 | 4,544 / <5 / 12 | 69,941 / 1,959 / 51 |

Joined combines hot and tunnel. Whole compiles joined with full link-time
optimisation. Train afresh with the same flag. Reusing an ordinary profile
lost hundreds of functions. Whole has 111 frequently used instruction
lines at saturation, against 144 in joined, 183 in Goose and 362 in
closing Blood. With a changing mix of events in S2, whole still has 1,329
such lines against 766 in Goose.

At saturation the executable made about 156 direct internal calls per
request in closing Blood, 11 in joined and four in whole. Calls through
pointers went from nine to six. For S2 the internal calls fell from 1,041
in joined to 313 in whole. Count the call instructions by address, leaving
out the procedure linkage table from the internal count.

For S2, whole spent about 22,340 instructions in libk5crypto, with 241
instruction misses. Goose spent 19,690 there, with 237 misses. Neither
used OpenSSL on this plain path. The larger gap is in the executable
itself, with 39,449 instructions against 18,401 and 1,499 misses against
829. Goose spent more in libc, 14,335 against 6,332. In whole the first
places to look are the worker turn, service and session driver. Together
they account for about 521 simulated misses. Attribute each line to the
function at its middle in a link map checked against the binary.

### Other layouts tried on joined

| Experiment | S1max instructions | S1 pages | S2 misses | Decision and risk |
| --- | ---: | ---: | ---: | --- |
| Split cold machine blocks | 2,260 | 13 | 2,118 | Fewer pages, little change in misses. Low |
| Split and use HFSort | 2,242 | 14 | 2,106 | Smaller reach in S2, still 42 pages. Low |
| Order 397 functions by use per byte | 2,250 | 9 | 2,087 | Reaches fewer pages but costs a branch-specific order file. Medium |
| Reduce inlining | 2,245 | 15 | 2,052 | More instruction lines at saturation. Low |
| Align functions to 16 bytes and use ExtTSP | 2,252 | 16 | 2,069 | Six fewer hot lines, little else. Low |
| Optimise for size, fresh profile | 3,356 | 14 | 2,119 | More instructions for little space saved on the hot path. Low |
| Whole program with less inlining | 2,092 | 11 | 1,956 | Six fewer instructions, more S2 misses. Low |
| Whole program with ordinary inlining | 2,098 | 10 | 1,886 | Take this to hardware. Low |

The extra compiler switches went through a temporary clang driver. Start
with `-fsplit-machine-functions` for the first five rows. Use lld's
`--call-graph-profile-sort=hfsort` for the second. For the third, order
by instructions per byte in S1max, then S1, then S2. Use
`--symbol-ordering-file`. For less inlining set the LLVM thresholds
`inline-threshold`, `hot-callsite-threshold` and
`locally-hot-callsite-threshold` to 55, 170 and 110. Use
`-align-all-functions=4` and `-enable-ext-tsp-block-placement` for the
fifth. Whole already splits cold blocks. Adding the first switch again
produced identical bytes.

A link with `-z max-page-size=2097152` gave the text segment 2 MiB
alignment, but the segment was just over 1 MiB and started part way
through a page. It contained no complete large page. Leave this out.

### How to build the next four

Use the branch `compete/blood-ceiling-` followed by the name of the
design. Start in this directory of that checkout. Set `out` to an
absolute directory.

```sh
export BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20
blood build proxy.main --pgo use=proxy.profdata -o "$out/joined"
# In each of whole, vector and packed, set name to the design.
blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/$name"
```

| Design | Commit | Question | Risk |
| --- | --- | --- | --- |
| joined | `f72480fc` | Can hot and tunnel keep their gains in one program? | Medium, two routes back to the general session |
| whole | `02594962` | Does the smaller path help at 512 connections and in S2? | Low over joined |
| vector | `73600eb6` | Does doing the same operation on a group help under load? | High, more time before the first send |
| packed | `9df52aa7` | Can adjacent storage make the grouped design cheaper? | Medium over vector, more offsets to track |

Vector replaces the loop for repeated exchanges. Take a group of up to
sixteen different ready connections. Never wait for more. Read all, fit
the heads, issue the writes, then settle the results. Process the group
before an ordinary event or a second event for one of its connections.
The checks stay with the owner. Check each idle server immediately before
sending. The tests include a server ending between fitting and sending,
and one split answer among 33 clients.

Packed puts the next read straight after the last in a worker buffer and
appends outputs in another. Rows store offsets. Each slow destination
takes its own unsent tail. Under saturated S1 the model lost 39 data
lines per request from the shared 256 KiB cache with separate buffers.
Packing brought this down to one but added about 104 instructions.

The patterns in all four designs belong to a single connection. The two
clients in the isolation test change their paths and bodies. One changes
a field and returns to the ordinary session while the other stays in its
compact run. Choosing the wrong pattern and substituting the wrong body
each failed the test in separate trials. The test alone is on hot at
`83db5200`. It changes no production code.

Two more relays in `98ead852` isolate the cost of checking idle servers.
Build `proxy.floor.single.main` and `proxy.floor.vector.main` without
a profile. Both collect up to sixteen requests. Single checks each
socket before sending. Vector checks the group once. In separate
two-second traces at saturation, single called poll 60,472 times for
60,459 requests, vector 6,270 times for 80,202. These are counts under
tracing. The time between a group check and a send can include other
sends. Keep the group check in the private relay only.

### Checks on these builds

The combined source passed 331 Blood tests, the grouped designs 332
each. All passed check and lint and the nine separate KDC tests. In a
private copy of packed the two-client test also failed when the output
ranges overlapped and passed again with the original offsets. The two
relay entries passed check, lint and the suite of 328 tests. Adding them
left the ordinary proxy binary byte for byte the same.

Joined, whole and packed passed all 245 wire requirements with one worker.
Whole passed them with two workers too.
Vector passed with the ordinary profile before the whole-program build.
The 21 native requirements are separate. These are scouting builds.

All four profiles cover the same six loads as the previous set. The
instrumented runs collect counts only. The wrapper gives the proxy
SIGTERM while it is serving traffic. Each ordinary release build matched
its profile without stale functions and built twice with identical bytes.
On both one and two workers each of the four binaries completed 1,000
requests, 75 new tunnels and a 16 MiB transfer each way on four tunnels
with no missed arrivals or errors.

For Bravo add `BLOOD_CPU=x86-64-v2` to the build environment on the VPS.
The compiler reports four stale functions in whole, packed and trained, five in
joined. The closing build had five. The profiles are those for the race
machine. All four v2 builds and the first splice and edge relays each
passed a short run of 3,000 requests and 300 new tunnels.

## Second laptop race, 1 January 2027

Four blocks, 694 valid rows and none rejected. Each ratio is the median
of ratios in the same block. On one core the first comparison was against
the closing Blood build. Higher rates and lower times win. Treat differences
below about 3 % as open. The p99 and p99.9 varied too much to call.

| Measure | Blood | Goose | hot | active | direct | tunnel |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| S1max, thousands/s | 165.6 | 1.07 | 1.06 | 1.03 | 1.01 | 1.00 |
| S1max, 512 connections | 89.3 | 1.19 | 1.08 | 1.09 | 1.05 | 1.00 |
| S7 goodput at twice saturation, thousands/s | 91.2 | 1.16 | 1.04 | 1.04 | 1.05 | 0.99 |
| S2max, thousands/s | 13.2 | 1.08 | 0.99 | 1.00 | 0.98 | 1.02 |
| S1 at 16,000/s, median ms | 0.225 | 1.00 | 0.98 | 0.96 | 1.01 | 1.01 |
| S1 at 80,000/s, median ms | 0.234 | 1.03 | 1.01 | 0.94 | 1.02 | 1.01 |
| S1 at 130,000/s, p90 ms | 3.25 | 0.32 | 0.46 | 0.42 | 0.54 | 1.60 |
| S2 at 3,000/s, median ms | 0.487 | 0.93 | 1.00 | 0.99 | 0.98 | 0.93 |
| S4 both ways, GiB/s | 13.9 | 0.99 | 0.98 | 0.97 | 1.00 | 0.98 |

On two cores none of the prototypes clearly gained at saturation in
S1 or S2. Goose gained 6 % and 5 %. The medians with LAN delay were alike.
The second comparison used splice as the reference.

| Measure | splice | burst | group | quiet | recycle |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1max, thousands/s | 178 | 1.02 | 1.04 | | |
| S1 at 16,000/s, median ms | 0.227 | 0.70 | 0.99 | | |
| S1 at 80,000/s, median ms | 0.240 | 0.71 | 1.05 | | |
| S1 at 130,000/s, median ms | 0.270 | 0.77 | 0.93 | | |
| S1 at 130,000/s, p90 ms | 0.651 | 0.85 | 0.67 | | |
| S2max, thousands/s | 19.4 | | | 1.02 | 1.05 |

Burst spent 59 %, 22 % and 8 % extra CPU at the three rates. Group
spent about the same as splice. At light load burst left about 13 µs
above the 147 µs median without a proxy. Active saved just 4 % against
Blood. At S6 the peak was 17.7 MiB for paced, 36 for Blood and 131 for
splice, with the same p99. Recycle reached about 20,300 tunnels/s. The
gap from Blood to the two fastest tunnel relays is roughly half of Blood's
rate. The two tables come from separate parts of the race.

| Next experiment | Scale of the opportunity | Risk | Reason |
| --- | --- | --- | --- |
| Open a window after either direction, then learn from empty polls and reply times | 30 % off the light median | Medium | A late reply and a busy neighbour can both make the worker waste its slice |
| Reduce the work from accept to the last log line | 45 to 50 % more tunnels | High | Most of the checks missing from the relay are here |
| Isolate the memory read by each active pair | About 20 % more requests than hot at 512 | Medium | Connections own their own data |
| Start a long download with less space | About half the S6 peak | Medium | Check fast readers and long round trips too |
| Visit each direction together | A third off the high p90 in the relay | Medium | The order can affect tail latency |

### The same 512 connections under tracing

On the VPS use one worker, one warm request on each connection, then
two seconds of S1max. Take the middle half of the system call trace to
leave out setup and close. Trace buffer addresses without the data. A
request arrived as 161 bytes and went on as 193. Its reply arrived as
1,186 and went on as 1,255, including the 1 KiB body. All receives asked
for 16,384 bytes except the one-byte check. All sends used sendto on a
connected stream with no address. The two directions may have other
connections between them.

| Build | Client readable, in order | Server readable, in order | Waits per 1,000 requests | Events per wait, mean |
| --- | --- | --- | ---: | ---: |
| Blood | recvfrom DONTWAIT, recvfrom on server PEEK and DONTWAIT, send DONTWAIT and NOSIGNAL | recvfrom DONTWAIT, send DONTWAIT and NOSIGNAL | 3.9 | 511.65 |
| hot | read, poll one server for IN, PRI and RDHUP with timeout zero, send flags zero | read, send flags zero | 3.9 | 510.86 |
| Goose | recvfrom flags zero, send NOSIGNAL | recvfrom flags zero, send NOSIGNAL | 15.6 | 128 |
| splice | recvfrom DONTWAIT, send flags zero | recvfrom DONTWAIT, send flags zero | 3.9 | 511.76 |
| whole | as hot | as hot | 3.9 | 511.42 |

The peek returned EAGAIN. Poll returned zero. These calls and the wait
were the entire steady trace on each worker. No worker changed a watch,
set a socket option, allocated pages or called the kernel to read time
in those samples. A separate Blood thread checked available CPUs and
control groups. For example, alongside 19,737 requests on hot it made
130 openat, 240 read, 120 close, 10 clock_gettime, seven futex and five
sched_getaffinity calls. Goose had one rt_sigtimedwait on another thread.

All four used **one receive address** across both directions and all
512 connections. Blood lent a buffer from its worker. Hot reused its
16 KiB input, Goose its loop buffer and splice its pump buffer. Blood
sent from two addresses, the others from one. Changing where receives
land cannot explain the difference between hot and splice.

All set REUSEADDR on the listener and NODELAY there and on each dial.
The three proxies also set KEEPALIVE with KEEPIDLE and KEEPINTVL both
30 seconds. Splice left keepalive off. The Blood builds including splice
set QUICKACK to zero on each dial. Goose set NOTSENT_LOWAT to 131,072 on
the listener. Accepted sockets inherited the listener settings.

Blood, hot and splice called epoll_pwait2 with space for 512 events, a
one-second timeout, null signal mask and size eight. The socket watches
were level triggered for IN and RDHUP. Blood and hot also used OUT
while connecting. Goose called epoll_wait for 128 events with the
remaining timeout in milliseconds. It watched IN, PRI, OUT and RDHUP
with ET, and used EXCLUSIVE on the listener. Both proxies in Blood and
Goose keep a heap of deadlines, with a slot number and time in each
entry. A later deadline can wait for the old entry to come due. The
ordinary read and response limits are 30 and 300 seconds. Hot keeps
the current start time in its small record and still checks the queued
time in the full slot. Splice has no such timers.

| Build | Instructions | Data misses in 48 KiB | Data misses in 256 KiB |
| --- | ---: | ---: | ---: |
| Blood | 7,916 | 63.1 | 60.38 |
| hot | 2,285 | 33.3 | 30.75 |
| Goose | 4,971 | 41.7 | 34.30 |
| splice | 3,727 | 7.5 | < 0.1 |
| whole | 2,106 | 33.3 | 30.65 |

These are separate Callgrind runs. Subtract one second from four
at saturation, then divide by the extra successful requests. Use
64-byte lines, 12 ways at the first level and eight at the last.
At 256 KiB the difference between hot and splice amounts to about
1,960 bytes of cache line fills a request. The check of the queued
time alone accounts for two misses. The run record, the walk to the
two patterns and the comparisons account for most of the rest.
Goose misses slightly more often than hot in this model and still
wins on the laptop. The model omits the kernel and says nothing about
the time that a processor can hide behind other work.

#### How much of each connection stays in use?

Run S1max again with four warm requests per connection. Start half a
second into the eight measured seconds. In two consecutive three-second
windows use Lackey to trace every user-space data load, store and
modification. Count the union of addresses in the two windows. Exclude
instruction fetches and the kernel. Subtract the count at 64 connections
from the count at 512, then divide by 448. Repeat for distinct 64-byte
lines. All warm-ups and timed requests succeeded.

| Build | Bytes at 64 | Bytes at 512 | Bytes per added pair | Lines per added pair |
| --- | ---: | ---: | ---: | ---: |
| Blood | 115,980 | 774,092 | 1,469 | 42.11 |
| hot | 74,746 | 461,818 | 864 | 27.27 |
| Goose | 90,440 | 592,518 | 1,121 | 19.28 |
| splice | 26,256 | 74,640 | 108 | 3.94 |
| whole | 73,838 | 460,910 | 864 | 27.31 |
| models | 56,166 | 320,038 | 589 | 12.18 |

These are estimates of the working set, including any runtime work
that grows with the load. Goose touches more bytes than hot but they
fit on fewer lines. The misses in the previous table count a line
each time it has to come back. Here a line counts just once.

### What one tunnel costs

In a separate trace on one core, send 500 new tunnels/s for three
seconds, with 64 bytes through each. All five programs including hot
completed all 1,500. Each did one accept4, socket and connect, six
receives including the two ends of stream, four sends, one shutdown
and two socket closes. Hot was like Blood. Whole used read for two
receives and recvfrom for the rest. The others used recvfrom throughout.

| Per tunnel | Blood | whole | Goose | splice |
| --- | ---: | ---: | ---: | ---: |
| Wait for events | 8.47 | 7.55 | 7.47 | 6.90 |
| Check dial with poll | 0 | 1 | 0 | 0 |
| Change a watch | 4 | 3 | 2 | 3 |
| Set socket options | 5 | 5 | 4 | 2 |
| getrandom | 2 | 2 | 1 | 2 |
| Log write | 1 | 1 | 1 | 0 |
| Change signal mask around write | 2 | 2 | 0 | 0 |

Blood registers the client for reads, the server for writes then
reads, and changes the client watch on EOF. Whole can register the
server for reads straight away after a ready dial. Splice also adds two
read watches and removes the first to finish. Goose leaves both edge
watches until close. Three calls separate the socket options in Blood
and splice. All three are for keepalive. Wait counts depend on the
arrival rate. They will be lower when many events arrive together.

For program work, use the earlier S2 counts at 150/s. Take the difference
between four seconds and one second after warm-up. Attribute calls by
their instruction addresses in the executable and the matching build
with symbols. Here is a partition for the closing build, rounded to the
nearest instruction. Each charge includes work called from that site.

| Part | Instructions per successful tunnel |
| --- | ---: |
| Worker wait including the runtime | 11,580 |
| Accept, reserve a place, check the client and start its session | 3,708 |
| Issue a token from a warm ticket | 33,223 |
| Close and release the place, including the log | 7,448 |
| Other work requested by the session, including dial | 2,246 |
| Rest of the socket events, including parsing, writing, timers and watches | 26,475 |
| Other worker and runtime work | 2,097 |
| Total | 86,777 |

The event handler accounts for 69,392, of which 42,917 are calls from
serve to meet. The latter splits into the token, close and other requests
above. Inside close, emitting the line costs 5,378 before counting the
construction of its attributes. The call that splits the numeric upstream
address takes 828. There is no DNS lookup for this address. The normal
limits take one successful reservation and one return. Neither queues
a client nor wakes other workers at this load. The request and exchange
handlers account for 4,879 and 3,495. Checking the watches costs 2,122.
These finer counts overlap rows above.

The same warm token path runs in splice. It costs about 33,100 there out
of 50,442. Both check ticket lifetime and the source and return the breaker
retry time. Neither opens the breaker nor fetches a new ticket on each
success. Almost none of the 36,335 extra instructions is the cost of
issuing a token. Whole takes 68,207 against 40,681 for the trained relay.
These counts explain the program work at low load. They cannot assign
the gap in tunnels/s to user and kernel time at saturation.

### A worker that learns when to sleep

On `compete/blood-ceiling-awake` at `46bcc9b1`, build from the port
directory with the same flags as whole.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/awake"
```

Active waited for a reply only. It counted the time handling the batch
against the wait, capped it at 96 polls, and stopped waiting above a
mean of 100 µs that included the worker's own wake-up. In one local
run at 3,000/s it reached the poll limit before time ran out in 4,981
of 6,132 windows. It caught an event after an empty poll 1,112 times.

Awake starts after the batch, in either direction. A full window lasts
60 µs. A hit adds five points, a miss costs three. The worker starts
at 80 out of 160 and samples every seventh gap below 80. Stop at an
earlier timer. Pause for 10 ms after a long step between polls or
16 successive compact replies slower than 300 µs. The latter check
keeps overlapping arrivals from masking a long round trip. Polling
alone cannot start the next window or make a worker give up a tunnel.

With the same probes awake caught 5,800 events in 11,616 windows.
Adding 500 µs of delay cut the polling time from 460 ms to 7.4 ms
over the run including warm-up. With no traffic for 30 seconds the
release build used 1.1 ms of scheduled time on one worker and 1.6 ms
on two. All 64 idle tunnels answered afterwards in both runs. Check
the latency tails and the competing process separately on the laptop.

In a three-way lab check at 3,000/s with `-rtt 500us`, the first
version of awake used 32.1 µs of CPU per request. Whole used 17.4 and
the revised awake 14.5. All three rows were valid with 1,800 successes
each. In a separate run at 16,000/s the revised worker used 53.4 µs
locally, 11.6 with delay and 44.2 after removing the delay. It learns
both ways. Do not rank the times on this machine.

With a continuously runnable process pinned to the same core, repeat
three seconds of S1 four times in alternating order. No errors or
missed arrivals. The other process got 2.44 s of scheduled time at
3,000/s and 2.07 s at 16,000/s with awake, against 2.87 and 2.36 with
whole. The medians of the four p99.9 values went from 9.72 to 8.76 ms
and 14.67 to 6.54 ms. Both builds had an outlier above 55 ms. In an
earlier two-second sample awake lost at both rates. Tail safety remains
an open question for the laptop. Both worker counts passed all 245 wire
requirements. The 21 native requirements are separate.

### Adding duties to the relays

These are controls for trusted peers in a private loopback network.
Use a disposable KDC. Neither program is a proxy for general use.
Both take one setting at launch. Use the same binary at every step
within a series so that a different link cannot move the loop.

| Series | Branch after `compete/blood-ceiling-` | Commit | Entry | Environment |
| --- | --- | --- | --- | --- |
| S1max at 512 | steps | `512b2005` | `proxy.floor.steps.main` | `BLOOD_FLOOR_LEVEL` |
| S2max | setup | `7bdf9445` | `proxy.floor.setup.main` | `BLOOD_FLOOR_SETUP` |

Build from the port directory. Set `name` to the branch suffix in
the table. The log in each checkout also gives a loop to make six
wrappers for the lab.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build "proxy.floor.$name.main" -o "$out/$name"
```

All levels are cumulative. Include the old splice relay in each race to
check the cost of the new branches at level zero. Here are the VPS counts
before a race. The S1 runs used the same two cache sizes and subtraction
as above. In S2 warm up for one second, then subtract one second from
four more at 150/s. The last column is instruction misses at 32 KiB.
Every run used in these tables finished with no errors or missed arrivals.

| S1 level | Change | Instructions | Data misses in 256 KiB |
| ---: | --- | ---: | ---: |
| 0 | Relay alone | 3,900 | 0.02 |
| 1 | Keepalive | 3,904 | 0.04 |
| 2 | Read into a fixed worker buffer | 3,611 | 0.06 |
| 3 | Check the idle server with poll | 3,669 | 0.02 |
| 4 | Learn both patterns on each connection | 3,150 | 30.54 |
| 5 | Schedule read and reply deadlines | 3,341 | 31.50 |

Level four removed 519 instructions and added almost the entire cache
footprint of hot. The pattern test checks that the third head takes
the learned route in both directions. Each level completed a separate
1,000 requests and a transfer through four tunnels.

| S2 level | Change | Instructions | Instruction misses |
| ---: | --- | ---: | ---: |
| 0 | Relay alone | 50,658 | 965 |
| 1 | Keepalive | 50,738 | 967 |
| 2 | Count bytes and write the log | 57,386 | 1,373 |
| 3 | Proxy parsers and writers, route and port checks | 64,872 | 1,707 |
| 4 | Parse the numeric upstream and check the dial | 66,105 | 1,731 |
| 5 | Client address check and active place | 65,722 | 1,737 |
| | Whole in the same run | 68,951 | 1,927 |
| | Whole with batched logs | 67,186 | 1,894 |

Levels two and three account for about 14,100 of the 18,300 extra
instructions between the relay and whole in this comparison. The
last small fall is within the variation in runtime work. Level five
measures the uncontended active count. It has no admission queue or
general session, and none of these controls has the whole proxy's
failure handling. The checked dial must be ready at once. The important
question is which steps change the rate of complete tunnels.

### Changes to the complete proxy

Each branch starts from whole at `02594962`. There is a fresh profile
of the same six loads for each one. The name is the part of the branch
after `compete/blood-ceiling-`. Build in its port directory.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/$name"
```

#### Fewer writes at close

In ledger at `a4675988` each worker appends the fields straight to a
buffer at close. Take the time then. Write before the next wait and
on exit. Start another batch before a record would take it over 4,096
bytes with the newline. A longer line goes alone. Debug mode still
writes at once. Avoid formatting addresses a second time for disabled
debug messages. A later warning can come out before a completion.

On the VPS count write calls for the process over two seconds of S2.
Read and parse the log separately. Each success produced one completion
with 64 bytes each way. The call counts include other writes.

| Offered per second | Workers | Successes each | Whole writes | Ledger writes |
| ---: | ---: | ---: | ---: | ---: |
| 3,000 | 1 | 6,000 | 6,001 | 5,653 |
| 3,000 | 2 | 6,000 | 6,018 | 5,483 |
| 13,000 | 1 | 26,000 | 26,001 | 11,449 |
| 13,000 | 2 | 26,000 | 26,387 | 23,453 |

The last row is a repeat with ledger first. With whole first, whole
finished 26,000 with 26,026 writes. Ledger finished 21,008 with 8,778
writes and the generator missed 4,992 arrivals. Neither attempt had a
request error. Check both rates and saturation on the laptop. Batching
helps most when many completions reach the same worker together.

#### Less distance between the patterns

Models at `caa0749d` gives each run its own sequence of pieces for both
directions. For each fixed part store its complete input, the length of
the prefix common to input and output, then the remaining output bytes.
Check the entire input span before copying the prefix. Check the path
or field that follows as before. On a mismatch throw away the scratch
output and give the ordinary session the input. The original patterns
stay there. The second copy asks for up to 40 KiB plus ten pieces and
bookkeeping. No bytes are shared across clients.

At 512 connections the simulated misses fell from 33.3 to 19.1 in
48 KiB and from 30.65 to 14.42 in 256 KiB. Instructions rose from
2,106 to 2,154. At 64 connections the misses in 48 KiB fell from
31.4 to 8.6. Both fit well in 256 KiB with fewer than 0.3 misses.
Compare S1max at 64 and 512 and with changing fields.
Check for the cost of making a fresh copy when the run is short.

#### Reuse a wake-up

Alarms at `257ab4be` keeps a wake-up with its slot. A new session in
the same place needs another entry only if its deadline is earlier.
Check the current session when the time comes. Clear the entry even
if the slot is empty. A move to another worker leaves the wake-up
behind. Rebuild the heap from the earliest times when it exceeds
twice the number of slots plus 64. This bounds the number of entries
even when deadlines move earlier many times in a row.

The test for 10,000 replacements took the heap from two entries to
10,002 on whole. It stayed at two with alarms. The same test checks
an empty slot at expiry and a succession of earlier deadlines.

Send 3,000 new tunnels/s to one worker for 40 seconds. Sample
`Pss_Anon` in the process's `smaps_rollup`. Both versions finished
120,000 tunnels with no errors or missed arrivals.

| Seconds | 2 | 7 | 12 | 17 | 22 | 27 | 32 | 37 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Whole, KiB | 1,624 | 1,960 | 2,192 | 2,436 | 2,672 | 2,904 | 3,048 | 3,048 |
| Alarms, KiB | 1,420 | 1,420 | 1,480 | 1,480 | 1,480 | 1,480 | 1,480 | 1,480 |

Whole levelled off after the 30 s read limit. Its rise is consistent
with 16 bytes per new tunnel over that interval. Alarms did not have
to wait for expiry to reuse the space. This is anonymous memory in
the process. It leaves out sockets and other kernel memory. In the
short S2 count at 150/s alarms took 69,550 instructions per tunnel,
within 1 % of whole. That count ends before the first expiry.

#### Room for slow readers

Room at `72166c8d` starts with 64 KiB when the reply head shows a
long body. As in paced, hold the server receive buffer and limit
the unsent bytes at the client and the amount spliced at once.
Keep the proxy's ways out for a client that starts sending, a
stalled peer and a slow server. Before growing the limit subtract
unacknowledged bytes from the count passed to the socket. At full
speed stop asking the kernel. A slow interval can lower it again.

One five-second S6 block at 3,000/s gave peaks of 24.0 MiB for whole,
23.5 for room and 17.5 for paced. Other activity on the VPS cost the
second block. We also tried leaving the rest of a blocked write in
its pipe while the limit applies and more plain body bytes are due.
A second control kept the limit at 64 KiB even for a fast reader.
The three private builds used the room profile without retraining.

| Two short S6 blocks | Peak MiB, first | Second |
| --- | ---: | ---: |
| Whole | 22.2 | 22.1 |
| Room | 23.0 | 23.8 |
| Room with a fixed limit | 22.7 | 23.8 |
| Room keeping the pipe | 21.8 | 20.6 |
| Both | 20.1 | 23.2 |
| Paced relay | 16.9 | 16.8 |

These blocks ran for 600 ms at 3,000/s beside 64 slow readers.
All 12 rows were valid. A separate unlocked attempt exceeded the
lab's CPU allowance. None of its rows count. In two short S3 blocks
whole, room and the version keeping the pipe completed every transfer
without errors. A helper limited one download each for room and the
version keeping the pipe. A private test filled the client socket,
sent another request and checked all 600,000 body bytes after the pipe
was released. The fixed limit alone looks unpromising. We have yet to
recover the relay's saving in a full proxy.

With five seconds per row, the first build of room took 23.4 and
23.6 MiB against 23.7 and 23.6 for whole. Keeping the pipe took
21.6 and 21.1. The relay took 17.5 and 17.4. The eight rows retained
by the lab all passed. In the revised room at `f3cf277c` keep the
pipe only once the client socket has taken bytes of the final reply
and the ordinary output buffer is empty. A new request ends the limit.
The last bytes of a body take the ordinary route. The number of pipes
stays bounded. Other transfers have to copy when the pool runs out.
The full socket test passed twelve times with the verdict cache off.

On the revised binary, two five-second S6 blocks at 3,000/s gave
peaks of 26.9 and 25.1 MiB against 24.8 and 26.5 for whole. PSS fell
from 9.2 and 9.3 to 5.6 and 7.0. All rows retained by the lab passed.
At S3 the short runs at 500 µs added round trip gave 5.26 GiB/s down
and 6.00 up against 4.76 and 4.43 for whole. Without delay the figures
were 11.45 and 9.52 against 12.55 and 12.77. Only one of the two
blocks without delay supplied download rates. A helper limited the
other. Check throughput in both directions on the laptop.

For two more five-second blocks sample the proxy's control group
about every 100 ms. For each run take the sample with the largest
`memory.current` and show three charges from `memory.stat` at that
point. The lab records `memory.peak` separately. The samples may miss
that moment and the kernel updates the counters at different times.
All figures are MiB. The six retained rows passed.

| Build | Peak | Largest sample | Anonymous | Kernel | Sockets |
| --- | ---: | ---: | ---: | ---: | ---: |
| Whole | 24.46 | 24.46 | 9.28 | 1.20 | 13.89 |
| Room | 23.42 | 23.02 | 6.48 | 1.55 | 14.78 |
| Paced | 17.43 | 17.41 | 1.23 | 1.67 | 14.50 |
| Whole | 25.84 | 25.84 | 9.39 | 1.21 | 15.00 |
| Room | 22.18 | 21.71 | 6.39 | 1.56 | 13.77 |
| Paced | 17.60 | 17.37 | 1.23 | 1.67 | 14.47 |

Room saved about 3 MiB of anonymous memory here. The kernel charge
rose by about 0.35 MiB. Socket memory moved in both directions.
About 5 MiB of anonymous memory still separated room from the relay.

#### The read that chooses a pipe

Count the capacities of the four buffers in each active session and
the number of pipes with bytes for a client. Sample at 250 ms intervals
in private builds. A separate run with the generator alone as client
put all 64 slow readers on pipes. The lab put only some of them there.
The same binaries and server gave different results as the reads
split differently. After a short read the worker would copy the next
bytes into a buffer. Another short read could keep it copying.

In two 600 ms S6 blocks at 3,000/s, 21 and 35 of the 64 slow readers
held pipes. The other 43 and 29 held 5.37 and 3.62 MiB of output
buffers. Input buffers took no space at either sample. Try a pipe
on the strength of the known body length while pacing, even if the
last read was short. Both samples then had 64 pipes and no space
reserved by the client output buffers. In the first block the peak
rose from 21.7 to 24.4 MiB. In the second it fell from 19.8 to 19.2.
The process PSS fell in both. These were instrumented builds.

The final trial on this branch at `5748fb24` adds a fallback read when
the pipe takes nothing and the socket has neither ended nor failed.
The short read test failed on the previous build. It checks a pause
after the head, with and without a pipe.

| Five seconds at 3,000/s | Peak MiB, first | Second | Process PSS MiB, first | Second |
| --- | ---: | ---: | ---: | ---: |
| Whole | 25.55 | 24.17 | 9.79 | 9.94 |
| Room | 20.18 | 20.32 | 2.63 | 2.86 |
| Paced | 17.45 | 17.43 | 2.41 | 2.32 |

These are the lab's own figures. It kept six rows with no errors or
missed arrivals. An extra sampler stopped during the discarded runs
when a control group disappeared. Use only the lab figures above.
In two more 600 ms blocks the sampler caught about 2 MiB of anonymous
memory for room against 7.6 and 7.8 for whole. Socket charges went
the other way, 18.6 and 16.6 against 12.5 and 13.1. The short peaks
were 22.7 and 20.6 for room, 22.1 and 23.0 for whole. A saving in the
process can thus be much smaller in total or vanish altogether.

There is a cost to check. Two short S3 blocks with 500 µs added round
trip gave 4.57 GiB/s down for room against 5.61 for whole. Repeat with
six blocks. Room lost all six downloads, with a median ratio of 0.912
in the same block. The median rates were 4.18 and 4.59 GiB/s down,
4.54 and 4.87 up. Without delay the helpers limited both rows of whole.
All these transfers completed without errors. Keep room separate.
Before taking it further, test whether the same loss occurs on the
laptop and whether it is confined to the first long answer.

### Which to race

Use awake with the next set. For the set after that, use whole as the
common reference. All the builds below are for scouting. No gain in
the proxy follows from a count or a short run on the VPS.

| Build | Question | Opportunity | Risk |
| --- | --- | --- | --- |
| awake | Can it match burst on S1light and S1mid without a worse p99.9, with and without delay? | Up to 30 % off the median | Medium, another task on the same core |
| setup 0 to 5 | Where does S2max fall as the checks return? | About 45 to 50 % over Blood in the relay | Low as a control, incomplete outside the private network |
| ledger | Does writing many lines at once raise S2max with one and two workers? | 56 % fewer write calls in one run on one worker | Medium, records can wait for the rest of the batch |
| alarms | Does reusing wake-ups help S2max after the first 30 seconds? | About half the anonymous memory at 3,000/s | Medium, reuse and worker moves |
| steps 0 to 5 | Which step changes S1max at 512 connections? | About 20 % over hot in the relay | Low as a control, same restriction as setup |
| models | Do fewer cache lines improve S1max at 512 without losing on changing fields? | About 55 % fewer lines per connection than whole | Medium, extra allocation on a short run |
| room | Does S6 memory fall, and what happens to S3 with and without delay? | 4 to 5 MiB off two five-second peaks on the VPS | High, downloads slowed with delay and slow readers hold pipes |

All five full proxy builds passed the 245 wire checks with one worker
and again with two. Each passed check, lint and nine KDC tests.
The ordinary test counts were 336 for room, 335 for awake, 333 for
ledger and 332 each for models and alarms. The compiler
reported no stale functions. The builds with the saved profiles
matched those used for the wire checks byte for byte. The number
of training runs differed where the lab repeated a load. On each
branch the lab's native command passed 19 checks, marked FEAT-RULE-67
inapplicable and left P2 FEAT-AUTH-10 uncovered. The native command
uses the build lines in the lab catalogue. Live checks and judging
remain for the final designs.

## What the counts on Bravo change

On [Bravo](../../docs/plans/port-comparison/kernel-side.md) the cost of
a tunnel falls from 599,000 cycles in Blood to 564,000 in whole. Goose
takes 557,000 and the trained relay takes 486,000. Of the 78,000 cycles
between whole and the trained relay, about 40,000 are in the program.
Try both the log writer and the watch on a half-closed socket. Keep
the three keepalive options. The relays omit them.

At 3,000 requests/s the trained relay and Goose take 154,000 and
155,000 cycles. Whole takes 163,000. At 512 busy connections the
kernel misses the last-level cache 302 times per request with hot,
245 with whole and 210 with splice. The program misses 37, 36 and 8
times. These counts do not identify the cause. The difference in
cycles between hot and splice on Bravo is only 2.3 %. On the laptop,
adding a poll to splice cost 4 % of throughput at 512 connections.
Writing 30 private lines per connection cost 10 % there and about
2 % at 16 connections. These were separate controls. Their costs
need not add up. Try reducing the working set first.

### An orderly close between requests

At this stage Blood checked after reading the next head. See
[the later comparison](#three-ways-to-check-the-idle-server)
for the rule used in the candidate. In Goose,
[the worker](../goose/src/events.goose) advances its turn after a wait
and steps each connection as it visits its event. After a short plain
read, [doubt](../goose/src/net.goose) asks again in the same turn.
On a later turn [fits](../goose/src/exchange.goose) can use the
saved state until the worker has seen the server event. A later turn
alone does not show that the socket is still open. Blood's check is
also a snapshot. It says nothing about a close after the check.

A proposed case for both routes is a normal idle timeout.
Use a persistent client and short complete answers. The next client
event is already with the worker when the server finishes its write
side. The kernel reports EOF before the worker handles the request.
Require that no further request goes to that server socket. Allow a
fresh connection. The test in [lane_tests.blood](lane_tests.blood)
uses a real poller and a pair of local sockets to set this order
without a sleep. It passed on Blood and quill. It failed on a copy
of Blood that relied on its saved EOF flag.

I then checked both routes with two ordinary GETs and one worker.
With the orderly close pending, the first connection carried both
requests in three of three runs per route on Goose. It carried only
the first in all runs on closing Blood, hush, wave, spring and
share. With the connection still open, all six programs reused it
on both routes.

This is a proposed continuity rule. [STD-I3](../../lab/contract/catalogue.json)
concerns which response bytes reach the client. A FIN alone carries
none. Keep the two verdicts separate. The cost of the later check
on Bravo at 512 connections was 1.3 % of cycles in hot and 2.6 % in
Blood. Neither figure measures its effect on the laptop.

### Tunnel calls under tracing

Quill at `d3a22e3b` starts with ledger. It writes the completed lines
straight from the buffer. Ignoring SIGPIPE is checked at startup.
Other log messages keep the signal guard. Flush before waiting for
tunnels from another worker on a poller failure. The old version
failed that test. There can still be one unwritten batch per worker
if the process crashes. Each of quill and hush completed 1,100 tunnels
with two workers after the reader of the log pipe had exited. Both
then drained and exited normally.

Hush at `b592aad6` gives the other end of the tunnel one more turn.
The worker still has to read zero. On the first repeat of that event,
if there is nothing to write, remember the repeat. A further report
switches to an edge watch. Errors and writes still get service.
The test failed on quill at the first repeat. It also checks for
sleep and delivery of a later reply.

On the VPS trace a single worker for two seconds with 64 bytes each
way. Count only changes of an existing watch in the MOD columns.
Each tunnel needs two registrations too. All six runs had one record
per success with both byte counts right. No errors or missed arrivals.

| Tunnels/s | Build | MOD per tunnel | Waits per tunnel | Total log writes | Times SIGPIPE blocked |
| ---: | --- | ---: | ---: | ---: | ---: |
| 150 | ledger | 1.00 | 8.05 | 303 | 303 |
| 150 | quill | 1.00 | 7.68 | 295 | 3 |
| 150 | hush | 0.78 | 8.05 | 303 | 3 |
| 3,000 | ledger | 1.00 | 1.39 | 3,422 | 3,422 |
| 3,000 | quill | 1.00 | 1.28 | 4,290 | 3 |
| 3,000 | hush | 0.31 | 1.15 | 2,426 | 3 |

The last two columns include startup and exit. Tracing changes when
the other end gets to run. The same Callgrind count as above at 150/s
gave 67,186 program instructions for ledger, 63,712 for quill and
62,082 for hush. Judge by S2max and latency. A peer that takes longer
to finish can cost hush one more wait.

### Where a short exchange lives

Dense at `b1f64b33` puts each active pair, timer and two patterns in
one 704-byte row. Both descriptors, both serials, the clock and the
counters fit in the first 64 bytes. The next lines hold the direction,
body length, pattern lengths, up to ten pieces and 544 bytes of text.
A larger pair uses the ordinary session. A change of deadline needs
no visit to the session. Copy the queued time back on leaving. The
timer test failed when that copy was left out.

Shapes at `f0e3e8ef` keeps the two sets of lengths and offsets once per distinct
layout in the worker. Compare the entire layout on entry. Count the
owners and reuse an entry only when none are left. At 64 active
layouts, new ones stay in the ordinary session. A worker also stores
one copy of its own HTTP/1.1 Via line. Every fixed byte of input still
has to match this client's own pattern. No field value from either
peer enters the table. The two-client test checks sharing as well as
different values, bodies and a change of layout. It failed when the
lookup was disabled.

For a separate count on the VPS, record the lengths when the first
slot enters a run. At 16 connections send 1,000/s for one second.
At 512 send 3,000/s for two seconds. Each had two layouts in that
slot, first one gap and then two. No missed arrivals or errors.
Count the distinct 64-byte lines containing the fields and text
read or written across a request and its answer. The lines are the
footprint of the private row. They exclude shared storage, speculative
loads, the stack and all kernel work.

| Row | Bytes before text | Request text | Reply text, first then second | Private lines, first then second | Pages of 4 KiB |
| --- | ---: | ---: | ---: | ---: | --- |
| dense | 156 | 158 | 336, 206 | 11, 9 | 1 or 2 |
| shapes | 70 | 126 | 304, 174 | 8, 6 | 1 or 2 |

A full 512-row array spans 352 KiB in dense and 320 KiB in shapes,
or 88 and 80 pages plus up to one page for the starting offset.
Both still use the worker's event list, scratch input, scratch
output, date, limits and stop flag. Shapes also reads a shared
layout and Via. The timer heap sees a push only for an earlier
wake. A miss, a partial send, a signal or a real timeout still
takes the session back.

Repeat the [working set trace](#how-much-of-each-connection-stays-in-use)
after four warm requests. Count distinct data addresses, lines and
4 KiB pages across both windows. The pages include the worker and
runtime. Divide the increase from 64 to 512 connections by 448.

| Build | Pages at 16 | Pages at 64 | Pages at 512 | Bytes per added pair | Lines per added pair |
| --- | ---: | ---: | ---: | ---: | ---: |
| whole | | 153 | 809 | 864 | 27.31 |
| models | | 138 | 901 | 589 | 12.18 |
| dense | 52 | 63 | 142 | 491 | 9.44 |
| shapes | 55 | 65 | 137 | 397 | 6.44 |
| splice | | 49 | 76 | 108 | 3.94 |

Use the same Callgrind method as above. In a separate pass give the
first data cache 64 entries of 4 KiB each, fully associative. Its misses
estimate how often another page has to come in. It cannot measure the
cost of a page walk or the effect of translation by a virtual machine.
These are program counts. They omit the kernel.

| Build | Connections | Instructions per request | Data misses in 48 KiB | Data misses in 256 KiB | Page misses per request |
| --- | ---: | ---: | ---: | ---: | ---: |
| whole | 512 | 2,106 | 33.3 | 30.65 | 7.19 |
| models | 512 | 2,154 | 19.1 | 14.42 | 5.51 |
| dense | 512 | 2,062 | 12.5 | 6.29 | 1.75 |
| shapes | 512 | 2,253 | 10.3 | < 0.1 | 1.66 |
| splice | 512 | 3,727 | 7.5 | < 0.1 | 0.01 |
| dense | 16 | 2,212 | < 0.1 | < 0.1 | < 0.1 |
| shapes | 16 | 2,406 | < 0.1 | < 0.1 | < 0.1 |

Small negative estimates after subtraction count as below 0.1.
Shapes trades a further three lines per pair for 9 % more
instructions than dense at 512. The 256 KiB count suggests why
that might pay on some machines. At 16 there is little left to
save in the model. At 150 tunnels/s the two builds took 68,968 and
69,310 instructions per tunnel, close to whole at 69,171.

### What to measure with large pages

Pages at `ce52d77d` uses dense with one extra reservation per
worker in place of its growing array. Take the next whole 2 MiB
inside a Blood vector with space for just over 4 MiB. Ask for a
large page there before filling it. Start at the first whole row
and leave room at the end so no active row crosses that boundary.
This accommodates 2,977 pairs. A higher slot number takes the
ordinary path. The default is MADV_HUGEPAGE. A refusal by the kernel
leaves ordinary pages. BLOOD_SMALL_PAGES=1 asks for MADV_NOHUGEPAGE
on the same range. Compare both with dense to separate the cost
of alignment and padding.

Build each of dense, shapes, pages, quill and hush in its own port
directory as for whole. Build pages once. Give the lab a second
name for it with the small-page setting.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/$name"
```

With an absolute output directory, make the second entry as follows.

```sh
printf '#!/bin/sh\nBLOOD_SMALL_PAGES=1 exec "%s/pages" "$@"\n' "$out" > "$out/small-pages"
chmod +x "$out/small-pages"
```

On Linux check the range with the hg or nh flag in the process's
smaps during the run. The advice can succeed without a large page.
On the VPS the active part in small pages took 12 KiB at 16
connections and 352 to 356 KiB at 512. The large page took 2,048 KiB in
both cases. These figures exclude padding before the aligned range.

In four blocks on the VPS, give each mode two seconds of S1max
on one worker and alternate the order. The table gives the ratio
of requests/s on large pages to requests/s on small pages in the
same block. Repeat after all other checks have finished.

| Connections | While other checks ran, range | Repeat, all four ratios |
| ---: | --- | --- |
| 16 | 0.29 to 0.90 | 1.43, 1.00, 0.86, 0.72 |
| 512 | 0.64 to 1.53 | 1.08, 1.40, 0.92, 1.03 |

All 32 runs used the requested page size and had no errors or
missed arrivals. Even the repeat leaves the result open.

### Next scouting comparisons

Use the same block for each comparison. Test changing fields too.
A count gives the opportunity, not the gain in throughput.

| Build against reference | Question | Opportunity | Risk |
| --- | --- | --- | --- |
| dense against models | Does S1max rise at 512 without falling at 16? | 142 pages in use at 512, down from 901 | Medium, a larger row and fallback on long heads |
| shapes against dense | Do three fewer lines per connection pay for the extra instructions? | 6.44 lines per added pair | Medium, the layout table can fill |
| pages in both modes against dense | Does translation account for the difference between machines? | One page for the active array | Medium, up to 4 MiB reserved per worker |
| quill against ledger | Does writing from the worker buffer help S2max? | About 3,500 fewer instructions per tunnel | Low, the signal rule has to hold at startup |
| hush against quill | Does saving the watch change help S2max and what happens at light load? | About 0.69 fewer changes at 3,000/s under tracing | Medium, a late peer costs another turn |

On Bravo compare dense, shapes and both modes of pages with models.
Count cycles, data TLB misses and last-level cache misses separately
in the kernel and program at 16 and 512. Check the actual mapping
on each machine.

All five builds passed check and lint, nine KDC tests and 245 wire
checks with one worker and again with two. The ordinary test counts
were 334 for quill, 335 each for hush and dense, 337 for shapes and
336 for pages. Each passed 19 native checks. FEAT-RULE-67 did not
apply and P2 FEAT-AUTH-10 still has no native check. Each saved
profile covered all six loads. The compiler reported no stale
functions and each rebuild matched the tested file byte for byte.

With a new trace field value on every request, dense, shapes and
pages each completed 6,000 requests at 16 connections and 6,000 at
512. No errors or missed arrivals. The focused release tests passed
on all three. Live checks and judgement remain for the finalists.

## Short tunnels at saturation, 1 January 2027

In the comparison of the four languages, Go led at S2max. There
were six blocks on one core and four on two. All rows were valid.
On two cores the proxies used 81 to 85 % of the budget.

| Thousands of tunnels/s | Blood | Go | Goose | Rust | Direct |
| --- | ---: | ---: | ---: | ---: | ---: |
| One core | 12.7 | 17.7 | 14.2 | 13.2 | 66 |
| Two cores | 22.0 | 26.8 | 23.2 | 18.3 | 66 |

On one core Blood needs 39 % more tunnels/s to catch Go. There is
room beyond that. Splice and recycle reached 19.4 and 20.3 thousand
in the earlier race. At 3,000 and 4,800 tunnels/s the medians were 0.438 and
0.610 ms for Go and 0.488 and 0.676 ms for Blood. At 600/s Go used
10 % more CPU. At 4,800/s they drew level. At saturation Go used
29 % less per tunnel. On one busy core that largely restates the
difference in throughput.

### Who does what

At `cf11a86c` the Go code lives at the root. For a plain CONNECT to
a numeric upstream with a warm ticket, the paths look like this.

| Step | Go | Closing Blood |
| --- | --- | --- |
| Accept | One goroutine keeps accepting until it must wait. It registers each client with the next loop in turn. | Each worker watches the listener. It accepts one client plus one per 64 events. |
| Start | The loop notes all the events in a batch before handling any. It admits the new clients and dispatches events. | The worker visits each event in order. A new client waits for the next poll. |
| Dial | The loop starts a non-blocking connect and tries the write straight away. It waits for writable if necessary. | The worker waits for the dial event. In whole and its descendants it first checks whether the socket is already writable. |
| Reply | For a simple 200 the loop queues the reply with any early server bytes. It pumps up then down in the same visit. Other replies can go back to a goroutine. | The worker parses the reply and flushes both ways in that visit. The same worker handles other replies too. |
| End | Each EOF leads to a shutdown of the other write side. A separate goroutine takes groups of finished tunnels after 5 ms and logs each. | The first EOF leads to a shutdown after pending output. Closing the client socket sends the last FIN. The worker logs the tunnel. Hush collects the lines in each turn. |

### How much the workers group together

On the VPS I used one core, 64 clients, four source addresses and 64
bytes each way for two seconds with no rate limit. I used the generator
and upstream at `512f8bdc`. I traced the proxy from start to exit with
strace following its threads. Count successful accepts per wait of
the tunnel loop, including waits with none. Go also used 0.070
waits per tunnel in the runtime poller. The last column counts
accepted client descriptors still open at waits with at least one.
A client can start another exchange while its last tunnel finishes.

| Build | Tunnels | Waits per tunnel | Events per wait | Accepts per wait | Open clients |
| --- | ---: | ---: | ---: | ---: | ---: |
| Go | 6,641 | 0.073 | 82.4 | 13.75 | 84.5 |
| Closing Blood | 6,138 | 1.002 | 9.0 | 1.00 | 9.6 |
| whole | 6,262 | 1.002 | 8.1 | 1.00 | 7.6 |
| hush | 6,675 | 1.002 | 8.0 | 1.00 | 7.4 |
| wave | 7,041 | 0.091 | 77.7 | 10.98 | 72.0 |
| spring | 7,168 | 0.072 | 83.9 | 13.84 | 74.3 |
| relay-single | 7,415 | 1.004 | 7.0 | 1.00 | 9.1 |
| relay-wave | 8,343 | 0.081 | 75.1 | 12.41 | 77.0 |

The busiest Go batch had 64 accepts between calls to the loop
poller. That counts work in another goroutine during the same
interval. Wave took at most 32 itself. The older loop usually
left most clients waiting for acceptance.

| Calls per tunnel | Go | Closing Blood | whole | hush | wave | spring |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| All threads including startup and exit | 30.12 | 31.26 | 31.22 | 28.11 | 26.43 | 26.37 |
| accept4 including misses | 1.036 | 1.000 | 1.000 | 1.000 | 1.026 | 1.000 |
| epoll_ctl | 2.08 | 4.00 | 3.01 | 2.05 | 2.02 | 2.02 |
| poll for the dial | 0 | 0 | 0.99 | 0.99 | 0.99 | 0.99 |
| setsockopt | 6.09 | 5.00 | 5.00 | 5.00 | 5.00 | 5.00 |
| shutdown | 2 | 1 | 1 | 1 | 1 | 1 |
| getrandom | 1 | 2 | 2 | 2 | 2 | 2 |
| Log writes, about | 1 | 1 | 1 | 0.86 | 0.08 | 0.07 |

The normal path has six socket reads, including two ends, and
four sends. Go uses write for both socket and log. It makes one
more keepalive setting. Its total includes 2.31 ppoll calls
per tunnel across threads. Tracing itself slows progress and
changes what runs together. These counts suggest a way to group
work. They cannot establish a saving in total CPU.

Repeat without tracing in fresh private networks. The TCP counters
gave 20.00 segments per tunnel at saturation for Go, Blood, whole,
hush and wave. There were no retransmits. At 600/s Go and Blood
both gave 20.03, including the small fixed startup cost. At
4,800/s both gave 20.00. The proxy threads together switched
context 8.07 and 5.93 times per tunnel at 600/s, 4.79 and 4.62 at
4,800/s and 0.037 and 0.047 at saturation. This includes switches
away from the CPU while runnable. A wait call need not sleep.

Two more passes at saturation, the second in reverse order, gave
these rates on the VPS. Each run lasted two seconds. There were
no errors, missed arrivals or retransmits. Both relays came from
the wave branch. Relay-single is the splice entry. The shared
host changed speed too much to settle the order.

| Thousands of tunnels/s | First | Second |
| --- | ---: | ---: |
| Go | 18.8 | 18.5 |
| Closing Blood | 20.1 | 15.2 |
| hush | 17.1 | 16.2 |
| wave | 20.9 | 16.7 |
| spring | 20.8 | 19.9 |
| relay-single | 22.3 | 19.9 |
| relay-wave | 19.3 | 19.1 |

The drop in log writes held without tracing. From the process
counters, hush wrote 0.49 times per tunnel on both passes. Wave
and spring wrote 0.09 to 0.11 times. The upstream threads switched
context 2.21 to 2.27 times per tunnel with hush and 1.31 to 1.79
with wave and spring.

### Small requests beside bulk transfers

On one laptop core the p99 in S1bulk was 12.4 ms on Blood, against
6.6 on Go, 7.1 on Rust and 7.2 on Goose. Two copies of Blood gave
12.4 and 14.2 ms. Check the concurrent direct requests and the
bulk rate before attributing the difference to the order of work.

A plain Blood tunnel can read up to 64 KiB by copying or 1 MiB
through a pipe in each direction per turn. The loop gives each
ready event one visit. A write of data held over from a previous
turn can also finish. In Go the loop can read four times in each
direction each time it pumps the tunnel. It can visit the same
tunnel again before the next wait.

To see the actual amounts, trace only splice and the waits on
one core of the VPS. Offer 3,000 small requests/s and 750 direct
requests/s beside four downloads. Sum the bytes from the four
upstream sockets into pipes between successive waits of the
tunnel loop. Count only turns that moved some of those bytes.
The trace changes the timing and the number of sockets ready.

| Build | Busy turns | Mean KiB per busy turn | Largest turn, MiB | Most from one socket in a turn, MiB |
| --- | ---: | ---: | ---: | ---: |
| Go | 1,092 | 15,925 | 28 | 8 |
| whole | 3,937 | 4,041 | 4 | 1 |
| share | 11,643 | 839 | 1 | 1 |

Go moved more between waits here. A smaller allowance in Blood
can still help. In share, divide 1 MiB by the number of events
returned. Allow each ready tunnel direction at least 64 KiB.
This limits reads into pipes. The worker visits every event as
before, including a write that can proceed again. Above 16 events
the sum may exceed 1 MiB. No socket has to wait for a fresh edge.

Repeat without tracing at 16,000 requests/s with 64 connections
and 4,000/s direct on 16. The four downloads ran alongside both.
Each two-second run completed 40,000 requests and all four flows.
The order in the table is the order of the runs.

| Build | Median ms | p99 ms | Direct p99 ms | Bulk GiB/s |
| --- | ---: | ---: | ---: | ---: |
| share | 0.343 | 1.47 | 1.71 | 9.63 |
| whole | 1.274 | 2.68 | 1.99 | 10.37 |
| whole | 1.528 | 6.96 | 5.19 | 9.51 |
| share | 0.349 | 2.60 | 2.37 | 9.78 |

The median moved far enough to warrant a race. The direct p99
varied too widely to tell what the proxy added at the tail.

### What to race next

| Comparison | Change and opportunity | Risk |
| --- | --- | --- |
| share `8ead6931` against whole `02594962` | Give busy tunnels smaller reads. The small median fell in both orders. | Medium. More calls per GiB can cost bulk rate. |
| wave `1c40638a` against hush `b592aad6` | With four or more events accept up to 32 clients on one worker or eight on a shared listener. About eleven times as many accepts per wait. | Medium. A burst can delay other visits or go to one worker. |
| spring `3e50aaa7` against wave | Watch the newly admitted client and read once before the next wait. About fourteen accepts per wait. | Medium. An empty socket costs a read. Setup work can hold the loop longer. |
| relay-wave against relay-single | The same accept rule on the splice relay, with one accept as the control. About twelve times as many accepts per wait. | Low as a private control. Both omit the duties listed above. |

Measure S2max and all three S2 rates on one and two cores. Include
Go in the same blocks. Check S1bulk against S1light with the direct
latency and bulk rate, then S4 both ways. Build in each branch's
Blood directory. The two relays use the wave branch and a private
network with trusted peers.

```sh
export BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20
blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/$name"
blood build proxy.floor.splice.main -o "$out/relay-single"
blood build proxy.floor.wave.main -o "$out/relay-wave"
```

Wave passed 336 ordinary tests, spring 337 and share 332. Each
passed check, lint, nine KDC tests, 19 native checks and all 245
wire checks on one worker and again on two. FEAT-RULE-67 did
not apply. P2 FEAT-AUTH-10 still has no native check. Each saved
profile covers all six loads. S2 contributed two runs on spring
and share and one on wave. Each rebuild matched the tested file
byte for byte with no stale functions. These are scouting builds.
Live checks and judgement remain for the finalists.

## Greedy admission, 1 January 2027

The lab isolated the accept rule by repeating the listener event
on closing Blood. In eight or nine pairs on the VPS, tunnels/s
rose to 1.07 times the original rate (95 % interval 1.02 to 1.12).
CPU per tunnel fell to 0.93 (0.89 to 0.97) and wakes of other
CPUs to 0.52 (0.41 to 0.67). With the change, the ratio against
Go was 1.00 (0.97 to 1.03).

Greedy at `3241e32f` starts with the same proxy and build flags
as the closing round. Take up to 64 clients on a listener event,
even if it is the only one. Take the normal admission path for
each. A worker can leave the first accept to another that holds
the lock. Once it starts, it waits for the lock on each subsequent
accept. Stop at an empty listener, an interruption, a full house,
an error or shutdown. Keep the earlier dial and first read so the
race can separate them from admission.

### Who owns the sockets?

A smaller group on a shared listener left the split to chance.
Instead keep the first client local and offer every second one
to the next worker. Only new clients ready to send a head can
move. Pass their places and original start times with them, before
the first watch. Reserve one delivery under the same lock that
marks the worker closed. If the worker has left or has an outstanding
delivery, keep the clients here. Post the group once per turn.
A worker that stops still receives what it has been promised.

Queue 16 or 64 clients together on a paused proxy in a private
network. Resume it and count the clients on each worker's epoll
descriptor before they send anything. Each row has 24 trials.
The two fixed watches per worker are the listener and the waker.

| Build | Clients | Smallest share in clients | Even splits | All on one worker |
| --- | ---: | ---: | ---: | ---: |
| Closing Blood | 16 | 0 | 5 | 1 |
| First try, cap of eight | 16 | 0 | 1 | 1 |
| Greedy | 16 | 8 | 24 | 0 |
| Closing Blood | 64 | 4 | 1 | 0 |
| First try, cap of eight | 64 | 0 | 0 | 1 |
| Greedy | 64 | 32 | 24 | 0 |

An even split is an observation here. It is not guaranteed. A
worker can get an odd number of clients or find its neighbour busy.
At low rates a single client stays with the first worker to wake.

### Short tunnels with 64 clients

Repeat the two-second trace above. Count accept4 successes by
thread and completion records by the worker writing to the log.
Every tunnel completed and had both byte counts right. On two
cores greedy made 362 wake-up writes from the workers to one
another. The token task made a further 208.

| Build | Cores | Tunnels | Waits per tunnel | Events per wait | Accepts by worker | Completions by worker |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| Closing Blood | 1 | 5,555 | 1.002 | 9.17 | 5,555 | 5,555 |
| Greedy | 1 | 6,126 | 0.094 | 85.53 | 6,126 | 6,126 |
| Closing Blood | 2 | 4,593 | 1.051 | 8.72 | 2,155 and 2,438 | 2,155 and 2,438 |
| Greedy | 2 | 5,134 | 0.210 | 39.39 | 3,202 and 1,932 | 2,797 and 2,337 |

Without tracing, run closing Blood, greedy, greedy and closing
Blood at each rate on the VPS. Each run lasted two seconds.
All 380,641 tunnels had one completion record with 64 bytes each
way. No errors or missed arrivals. To estimate work per thread,
take the bytes written less eight per write. That removes eventfd
writes and leaves one similar-sized record per tunnel. At saturation
the smaller worker share was 49.5 and 49.9 % on greedy, 48.0 and
49.1 % on closing Blood. At 600/s the shares were 35.7 and 29.1 %
on greedy, 3.6 and 44.6 % on closing Blood.

| Cores | Tunnels/s | Closing median ms | Greedy median ms | Closing p99 ms | Greedy p99 ms |
| ---: | ---: | --- | --- | --- | --- |
| 1 | 600 | 0.409, 0.419 | 0.400, 0.439 | 2.63, 1.81 | 1.32, 2.51 |
| 1 | 3,000 | 0.251, 0.259 | 0.243, 0.258 | 3.32, 3.47 | 2.88, 6.47 |
| 2 | 600 | 0.441, 0.445 | 0.394, 0.443 | 2.45, 3.10 | 1.97, 3.33 |
| 2 | 3,000 | 0.254, 0.258 | 0.290, 0.252 | 2.60, 3.51 | 4.34, 5.42 |

At saturation on one core closing Blood reached 15.2 and 18.2
thousand tunnels/s. Greedy reached 17.6 twice. The upstream threads
switched context 2.06 and 1.83 times per tunnel with closing Blood,
1.24 and 1.34 with greedy. On two cores closing Blood reached 25.6
and 24.2 thousand, greedy 19.8 and 23.0. The number of waits fell
on both core counts. The rate on two cores warrants a closer look.
The machine was shared and other checks ran during these trials.

Repeat on two cores in six adjacent pairs of three seconds each,
alternating which build ran first. All 876,753 tunnels completed
with the correct byte counts. Greedy won three pairs and lost
three. The median of its rate divided by closing Blood's was
1.00, ranging from 0.70 to 1.21. Its smaller worker share ranged
from 43.4 to 49.6 %. This settles neither the speed nor the cost
of the handover.

| Change | Size of the opportunity | Risk |
| --- | --- | --- |
| Accept until the listener empties or the turn limit is reached | 0.91 fewer waits per tunnel on one core | Medium. An extra empty accept at low rates and a longer turn during bursts |
| Share a group with the next worker | Both workers owned half of each burst in this sample | Medium. Extra messages, contention and a delay until the last accept |
| Cap each visit to a shared listener at eight, with no transfer | One worker could still take all 64 | Dropped. The limit did not guarantee a share |

For scouting, build in the Blood directory on
`compete/blood-ceiling-greedy` with the closing flags.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.main --pgo use=proxy.profdata -o "$out/greedy"
```

Race S2max and the three fixed rates on one and two cores against
closing Blood, the repeated listener event, wave and Go. Look for
a change in tails at 600 and 3,000/s. Watch the two-core rate in
particular. Check S1bulk and S4 for delays to established clients.
The first write after connect and the grouping of requests by
direction remain separate questions.

Greedy passed check, lint, 332 ordinary tests, nine KDC tests,
19 native checks and 245 wire checks with one worker and again
with two. FEAT-RULE-67 did not apply. P2 FEAT-AUTH-10 still has
no native check. The profile covers all six loads, with three
runs for S2 and one each for the rest. The compiler reported no
stale functions. A rebuild from the saved profile matched the
tested binary byte for byte. Live checks and judgement remain
for the finalists.

## The first CONNECT write, 1 January 2027

Dash starts from greedy `3241e32f`. It changes neither admission
nor the grouping of clients. Keep the closing compiler options.
For an upstream CONNECT on plain TCP, prepare the normal request
once and try to write it immediately after starting the connection.
The first data still carries the handshake ACK. If all the bytes
go through, watch the socket for a response straight away.

Keep the prepared bytes with the dial until the socket opens.
A blocked send still waits for writability under the original
limits. On a dial failure the next address gets the same bytes.
The first positive write ends address selection. Carry any tail
into the ordinary queue. Leave TLS, direct connections, debug
logging and ordinary HTTP on the existing path.

### What changes in the kernel

Use the same private networks, 64 clients, four source addresses
and 64 bytes each way as for greedy. Count the calls of all proxy
threads from start to exit under strace. For the delayed run add
2 ms each way just between proxy and upstream. Tracing changes
the order of events, so measure time in separate runs.

| Load | Cores | Build | Tunnels | Writable registrations per tunnel | epoll_ctl | Waits | Events | Sends | All calls |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Saturated | 1 | Greedy | 5,729 | 1 | 4.00 | 0.101 | 8.16 | 4.00 | 30.43 |
| Saturated | 1 | Dash | 5,753 | 0 | 3.00 | 0.085 | 7.10 | 4.00 | 29.38 |
| Saturated | 2 | Greedy | 5,289 | 1 | 4.00 | 0.244 | 8.30 | 4.00 | 31.17 |
| Saturated | 2 | Dash | 5,329 | 0 | 3.00 | 0.198 | 7.33 | 4.00 | 30.17 |
| 600/s | 1 | Greedy | 1,200 | 1 | 4.00 | 8.366 | 9.79 | 4.00 | 40.01 |
| 600/s | 1 | Dash | 1,200 | 0 | 3.00 | 7.114 | 8.63 | 4.00 | 37.74 |
| 600/s with delay | 1 | Greedy | 1,200 | 1 | 4.00 | 7.358 | 9.97 | 4.00 | 38.99 |
| 600/s with delay | 1 | Dash | 1,200 | 1 | 4.00 | 7.803 | 9.98 | 5.00 | 40.62 |

Each of the last six columns is per tunnel. Without delay every
first write went through. One fewer event saved about a whole
wait at 600/s. At saturation the same wait already served many
connections. With delay all 1,200 first writes returned EAGAIN.
The fifth send then buys nothing. Both builds still set five
socket options and sent about 20 TCP segments per tunnel over
the two connections together.

### When the client hears back

Run greedy, dash, dash and greedy for two seconds each at
each rate. All 303,652 tunnels without delay had a completion
record and the right byte counts. No errors or missed arrivals.
Each cell below holds both runs, in order, in ms.

| Cores | Tunnels/s | Greedy median | Dash median | Greedy p99 | Dash p99 | Greedy p99.9 | Dash p99.9 |
| ---: | ---: | --- | --- | --- | --- | --- | --- |
| 1 | 600 | 0.454, 0.719 | 0.429, 0.353 | 4.73, 5.95 | 3.43, 3.55 | 11.57, 9.14 | 4.24, 6.73 |
| 1 | 3,000 | 0.380, 0.325 | 0.409, 0.310 | 5.06, 5.46 | 5.13, 4.96 | 9.99, 8.95 | 8.14, 8.24 |
| 2 | 600 | 0.417, 0.404 | 0.427, 0.388 | 16.15, 6.57 | 4.28, 4.04 | 26.02, 16.35 | 6.60, 5.95 |
| 2 | 3,000 | 0.355, 0.347 | 0.306, 0.333 | 5.98, 6.34 | 5.98, 6.11 | 9.34, 12.81 | 11.24, 11.17 |

On one core at saturation greedy reached 13.23 and 12.37
thousand tunnels/s. Dash reached 15.46 and 13.68. Its second
p99.9 reached 76 ms against 19 ms for greedy. On two cores
greedy reached 16.27 and 17.01 thousand, dash 16.84 and 17.85.
By the same estimate from log bytes as above, the smaller worker
took 49.4 and 49.2 % on dash. The threads upstream switched
context 0.85 and 0.82 times per tunnel against 0.97 and 0.89
on greedy. The two samples favour dash for rate. Neither the
rate nor the tails are settled on this shared machine.

With delay on one core all 28,800 tunnels completed with the
right byte counts. Both builds had medians of 12.49 and 12.55 ms
at 600/s. At 3,000/s greedy took 12.81 and 13.21 ms, dash 13.47
and 13.34. At 600/s the two dash p99s of 17.63 and 20.91 ms
both exceeded greedy's 15.96 and 16.35. Include a delayed
network in the comparison. The risk is medium. If the local
gain holds, try waiting normally after repeated blocked writes.

Dash at `15cf1b4f` on `compete/blood-ceiling-dash` passed check,
lint, 334 ordinary tests, nine KDC tests and all 245 wire checks
with each worker count. The native run passed 19. FEAT-RULE-67
did not apply and P2 FEAT-AUTH-10 still has no native check.
The profile has one run of each of the six loads, with no stale
functions. The rebuild matched byte for byte. Build from the
Blood directory as for greedy.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.main --pgo use=proxy.profdata -o "$out/dash"
```

## Third laptop race, 1 January 2027

The lab returned 509 rows, one invalid. These are medians of
ratios within blocks to closing Blood at `d9168012`. There were
at most six blocks for one core. Read differences below about
3 % as unresolved. Higher rates and lower times are better.

| Measure | Goose | Hot | Whole | Awake | Models | Ledger | Splice |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| S1max, one core | 1.07 | 1.05 | 1.05 | 1.05 | 1.06 | 1.05 | 1.11 |
| S1max, 512 connections | 1.15 | 1.08 | 1.09 | 1.08 | 1.13 | 1.07 | 1.31 |
| S1max, two cores | 1.05 | 1.03 | 1.02 | 1.17 | 1.04 | 1.02 | 1.06 |
| S2max, one core | 1.04 | 1.01 | 1.09 | 1.11 | 1.06 | 1.15 | 1.50 |
| S2max, two cores | 1.08 | 0.98 | 1.06 | 1.07 | 1.05 | 1.08 | 1.13 |
| S1 light median | 0.97 | 0.99 | 0.99 | 0.79 | 0.98 | 0.98 | 0.99 |
| S1 middle median | 1.02 | 1.02 | 1.02 | 0.76 | 1.02 | 1.02 | 1.03 |
| S1 high median | 0.76 | 0.89 | 0.84 | 0.60 | 0.79 | 0.81 | 0.77 |
| S1 high p90 | 0.35 | 0.55 | 0.49 | 0.33 | 0.41 | 0.40 | 0.29 |
| S2 middle median | 0.87 | 0.98 | 0.91 | 0.83 | 0.93 | 0.90 | 0.77 |
| S7 goodput at twice capacity | 1.17 | | 1.07 | 1.04 | 1.14 | | |

In this set splice served about 5 % more requests on one core
than models, 16 % more at 512 connections and 30 % more tunnels
than ledger. On two cores awake passed splice for requests.
For tunnels splice led ledger by about 5 %. A relay can give a
new target only where it leads.

### What the controls cost

At 512 connections start with splice at 117,500 requests/s.
The six steps gave 1.000, 0.990, 0.956, 0.914, 0.844 and 0.832
times that rate. The largest differences were seven points for
the patterns, 4.2 for checking idle sockets and 3.4 for the worker
buffer. Each difference includes the effects of earlier steps.

In S2max splice reached 19,600 tunnels/s. The setup levels gave
0.960, 0.910, 0.737, 0.706, 0.717 and 0.716 of that rate.
Whole reached 0.728 and alarms 0.734. The 17.3 points between
levels one and two include the names, byte counts, formatting
and the write. That is about 3,400 tunnels/s. It cannot all be
attributed to the write from these figures.

Ink at `a1b04e74` on `compete/blood-ceiling-ink` separates them.
It is a control for trusted peers and a disposable KDC on a
private network. The ordinary proxy has none of these switches.
Use one executable at four settings in this order.

| BLOOD_FLOOR_SETUP | Work | Risk to the comparison |
| --- | --- | --- |
| 1 | Keepalive | Low. Same as setup |
| 6 | Add both names and byte counts | Low. One report for each 1,024 completed tunnels per worker |
| 7 | Add the full formatter and clock | Low. Same report, including the total length of the lines |
| 2 | Write every line | Low. Removes the occasional report |

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.floor.setup.main -o "$out/ink"
for level in 1 6 7 2
do
    printf '#!/bin/sh\nexport BLOOD_TOOLCHAIN=0.0.28 BLOOD_FLOOR_SETUP=%s\nexec "$(dirname "$0")/ink" "$@"\n' "$level" > "$out/ink$level"
    chmod +x "$out/ink$level"
done
```

On the VPS both orders completed without errors. Each of the 147
whole groups carried 65,536 bytes each way. The last partial group
per worker has no report. Level two wrote 81,624 records for
81,624 tunnels. Running the formatter without writing gave 15.7
and 22.2 thousand tunnels/s against 18.7 and 22.0 with the write.
The order reversed. Compare all four settings in the same blocks.

### What a cheaper idle check could promise

Keep the current check in the proxy. The proposed change for
consideration is a group of at most 16 plain, complete requests.
Fit all heads first. Check each socket in one poll with zero
timeout. Send only on quiet sockets, immediately in their original
order. Use no earlier result. Keep the tests for buffered input,
the connection owner and the route. End a group at a second
event for one of its connections or any ordinary event. Discard
a failed group check and check individually. TLS and incomplete
heads stay on their usual paths.

| Check | What the worker knows before reuse | Cost and risk |
| --- | --- | --- |
| Poll one after fitting each head, as today | At the last check before this write the server had no pending input, priority data, close or error | One call per request. A later close is still possible |
| Poll the group after fitting all heads | The same observation for every socket after its own request arrived | About one call per 13 requests in the private control. Earlier writes in the group can delay the later ones |
| Use the last event from the loop | The worker has seen no reason to retire the connection so far | No new call. A close already visible to the kernel can go unseen. Reject |

The single relay made 60,472 polls for 60,459 requests
and vector made 6,270 for 80,202. Tracing changes the rate.
The grouped snapshot gives up the individual check immediately
before each write. It needs a decision on that timing. The
test for a close before reuse still runs on blend.

If the check sees a close, open a fresh connection for the
request. After the check a close can lose the request or its answer.
A successful local write cannot tell whether the peer processed
the request. Resending on a lost answer could cause duplicate
processing. Keep the [existing retry rule](../../README.md#tunnel-setup-timeout)
and the [contract](../../lab/contract/catalogue.json) on all paths.
An ordinary request gets no automatic replay. Only a completed
407 challenge can allow a second CONNECT with a fresh token.
STD-I3 still requires that an idle server's bytes never supply
a later answer. A count of successful requests cannot establish
that property.

### Where awake buys time

On the laptop awake spent 30, 16 and 3 % more CPU per request
than closing Blood at light, middle and high load. With 1 ms
of network delay there was no visible median gain. At S2 light
it still spent 29 % more CPU per tunnel. Room used 46 % of
whole's peak memory with slow readers, about 18 against 40 MiB.
There was no visible loss in S3 down.

At S1 light awake cut the median by 21 %. Its p99 minus p50
was 1.15 times the old spread, with an interval of 1.12 to 1.30.
A faster median can widen this gap even if p99 stands still.
For example, take one block with the two reported ratios.
If the old median is M and the old p99 is P, the change in p99
is 0.15(P − M) − 0.21M. It is zero at P = 2.4M. The ratios
come from separate medians, so use the paired times in each
block to find how much each end moved.

I counted how replies arrived in a private build of awake on
the VPS. The time here runs from the worker's request turn to
its reply turn. It includes scheduling. Each run at 16,000/s
had 51,744 replies on the short path including warm-up. The
client percentiles exclude warm-up. There were 64 connections.

| Run | Client p50 / p99, ms | Gaps over 30 µs between polls | Replies over 300 µs | Of those, during a pause | Of those, caught after an empty poll |
| --- | --- | ---: | ---: | ---: | ---: |
| Forward | 0.127 / 0.203 | 40 | 21 | 6 | 12 |
| Reverse | 0.169 / 2.068 | 102 | 383 | 311 | 3 |

In the second run 68 more slow replies were ready on the
first poll. The active wait catches many short replies but
cannot help while the worker is off the CPU. A long gap also
pauses active waiting for 10 ms. Slow replies can cause pauses
themselves, so these counts do not show that the pause caused
the tail. At 3,000/s just one of 15 slow replies fell in a pause.
Keep the absolute p50, p99 and p99.9 from the laptop.

### Blend

Blend at `0e12b67c` on `compete/blood-ceiling-blend` combines
five changes to whole. Models keeps the two patterns together
for each connection. Ledger writes complete lines together
before the next wait, even when stopping after a poller failure.
Room limits how far a large reply can get ahead of its reader.
Greedy accepts until the queue empties or 64 clients have arrived
and offers alternate eligible clients to the next worker.
Awake checks for more work for up to 60 µs. Keep the individual
idle check. Leave dash out until its cost with delay is clear.

When connections overlap, a worker can find plenty of events
inside 60 µs even though no reply is quick enough to catch.
Take one sample when the first bytes of a CONNECT reply arrive.
Use the last progress time before advancing the read. The
second part of a split head must not count again. Apply the
same rule as for repeated HTTP requests. After 16 replies in
a row take over 300 µs each, pause active waits for 10 ms.
More slow replies renew the pause. A fast reply clears the
count. The split reply test failed before this change.

Two private builds with counters compared the combination
before and after this sample. One worker served 64 clients
for two seconds per load. Each tunnel echoed 64 bytes.
The delay applies to every round trip. Polling time excludes
gaps over 30 µs. CPU is scheduled time for the whole proxy.

| Delay | Tunnels/s | Active waits before / after | Polling ms | CPU µs per tunnel | Client median ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 ms | 600 | 1,502 / 18 | 56 / 0.37 | 150 / 121 | 6.439 / 6.439 |
| 1 ms | 3,000 | 11,332 / 19 | 238 / 0.36 | 124 / 83 | 6.406 / 6.406 |
| None | 600 | 10,289 / 10,396 | 213 / 200 | 330 / 309 | 0.417 / 0.384 |
| None | 3,000 | 43,485 / 47,944 | 665 / 688 | 200 / 193 | 0.263 / 0.232 |

This shows that the worker stops polling on the delayed path.
The CPU and latency estimates need repeats. At 3,000/s with
delay even the p99 moved from 11.37 to 16.48 ms in one pair.

The release builds completed 464,675 tunnels at saturation
on the VPS. The record count and byte totals matched in both
directions. Runs lasted two seconds in each order. Writes
include wake-ups. They count calls across the proxy.

| Workers | Build | Thousands of tunnels/s | Writes per tunnel |
| ---: | --- | ---: | ---: |
| 1 | Greedy | 19.95 / 15.70 | 1.00 / 1.00 |
| 1 | Ledger | 16.50 / 15.24 | 0.515 / 0.433 |
| 1 | Blend | 22.03 / 16.01 | 0.103 / 0.135 |
| 2 | Greedy | 26.12 / 16.81 | 1.172 / 1.175 |
| 2 | Ledger | 23.73 / 21.55 | 0.544 / 0.540 |
| 2 | Blend | 20.02 / 18.27 | 0.599 / 0.602 |

With two workers blend used more writes than ledger and
trailed it in both runs. One p99.9 reached
59.9 ms. In a separate test the workers split each of 24
bursts of 16 clients and 24 bursts of 64 exactly in half.
An even split alone does not establish a gain.

With 512 connections on one worker, blend served 156,400 and
174,800 requests/s against 95,400 and 149,600 for models.
At 16 connections the rates were 107,100 and 108,000 against
107,400 and 80,100. At 16,000/s with 64 connections the
blend medians were 151 and 126 µs against 174 and 170 for
awake. One blend p99 reached 56.75 ms. The shared machine
varies too much to call these gains.

| Comparison for the laptop | What would carry over | Risk |
| --- | --- | --- |
| Blend against models and awake at S1max and S7 | The gains at 512 connections, on two cores and in overload | Medium. Longer turns can delay a reply |
| Blend against awake and closing Blood at fixed rates | Lower medians without a higher p99 or p99.9 | High. Keep the two ends of the spread for each block |
| Blend against greedy and ledger at S2max | Fewer writes and more tunnels per second | High. Two workers do more to share a burst |
| First reply sample against awake on a delayed network | Less CPU at the same median | Medium. A mix of quick and slow replies may keep the worker awake |
| Blend against room at S6 and S3 down | Lower peak memory without losing throughput | Medium. Readers compete for pipes |

### Five-second lab blocks on the VPS

Use one worker, two blocks each and the same release builds.
The lab repeated one row for other activity in each scenario.
All twelve retained rows were valid with no violations. Each
entry gives the first and second blocks in order.

| S1 at 16,000/s | Median µs | p99 µs | Spread µs | CPU µs per request |
| --- | ---: | ---: | ---: | ---: |
| Closing Blood | 129 / 143 | 238 / 226 | 109 / 83 | 17.5 / 19.9 |
| Awake | 129 / 135 | 238 / 339 | 109 / 204 | 49.1 / 55.0 |
| Blend | 138 / 122 | 251 / 186 | 114 / 64 | 55.6 / 58.9 |

The spread went both ways with blend. On this machine even
the smaller gap in the second block took almost a full core.
Do not transfer the CPU ratios to the laptop.

| S6 at 3,000/s | Peak MiB | Process PSS MiB | p99 µs |
| --- | ---: | ---: | ---: |
| Whole | 23.37 / 24.65 | 9.05 / 8.51 | 501 / 472 |
| Room | 24.40 / 23.86 | 8.46 / 7.67 | 382 / 257 |
| Blend | 20.23 / 21.37 | 3.62 / 3.63 | 269 / 386 |

### Checks and one open result

Blend passed check, lint, 348 ordinary tests, nine KDC tests
and 19 native checks. FEAT-RULE-67 did not apply. P2 FEAT-AUTH-10
still has no native check. All 245 wire checks passed with one
worker. With two workers 244 passed. P1 FEAT-LIMITS-7 failed
on the upstream route. Counts of descriptors other than sockets
rose from 21 to 27 to 29 to 31 over four batches.

The [rule](../../lab/contract/catalogue.json) allows a bounded
pool of spare pipes but rejects three successive increases.
Keep that result open. Four repeats of the same case on two
workers passed. I sampled the open descriptors roughly
every 60 ms during those repeats. In all 178 samples with one
socket there were seven other descriptors besides pipes and
four to thirteen pairs of pipe ends. One run went from thirteen
pairs down to four. Each worker keeps at most eight empty pipes.
The original counts fit seven, ten, eleven and twelve pairs,
but the failed run has no breakdown. This could be the check
rejecting a bounded pool. Leave both the case and the proxy
unchanged pending a decision.

This is a scouting build. Live checks and judgement remain.
The profile has one run of each of the six loads. The compiler
reported no stale functions. The rebuild matched byte for byte.
Build in the Blood directory.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/blend"
```

## Fourth laptop race, 1 January 2027

All 250 rows in four blocks were valid. Each entry is a ratio to
closing Blood at `d9168012`. Ranges show the extremes of the four
blocks. Higher rates and lower times are better.

| S2 | Go | Goose | Accept one | Accept all | Ledger | Quill | Hush |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Saturated, one core, 13,100/s | 1.38 | 1.11 | 1.03 | 1.14 | 1.16 | 1.19 | 1.21 |
| CPU per tunnel there | 0.71 | 0.90 | 0.97 | 0.87 | 0.85 | 0.83 | 0.82 |
| Saturated, two cores, 22,500/s | 1.23 | 1.09 | 1.00 | 1.01 | | 1.11 | |
| Light median | 0.98 | 0.93 | 1.00 | 1.00 | 0.97 | 0.97 | 0.96 |
| Light CPU | 1.08 | 0.90 | 1.01 | 1.02 | 0.92 | 0.91 | 0.90 |
| Middle median | 0.88 | 0.96 | 1.03 | 1.05 | 0.92 | 0.90 | 0.95 |
| Middle CPU | 0.95 | 1.00 | 1.03 | 1.04 | 0.96 | 0.94 | 1.00 |

With the same shim, accepting all against accepting one gave
1.10 (1.10 to 1.12) on one core and 1.02 (1.00 to 1.07) on two.
The one-core Go lead ranged from 34 to 48 %. Hush gained 19 to
24 %. Even the best full Blood build in this set still needs
about 14 % more tunnels per second to catch Go. On two cores
Go gained 18 to 29 % and quill 8 to 14 %.

| S1max | Goose | Models | Dense | Shapes | Pages | Small | Splice |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 512 connections, 91,000/s | 1.18 | 1.14 | 1.19 | 1.19 | 1.19 | 1.19 | 1.28 |
| 16 connections, 164,000/s | 1.08 | 1.07 | 1.07 | 1.08 | 1.08 | 1.08 | 1.11 |
| Changing field | 1.07 | 1.06 | 1.08 | 1.06 | 1.07 | 1.08 | 1.11 |

Dense and pages ranged from 1.18 to 1.20 at 512 connections
and shapes from 1.17 to 1.20. Middle medians were 0.76 to
0.77 with p90 at 0.17. Splice still led dense by about 7.6 %
at 512 connections and 3.7 % at 16. Use dense. Shapes adds a
shared table and pages adds a memory policy. Neither gained
over dense. Small pages matched large ones.

### Blend2 and the spare pipes

Start at blend. Keep its wait rule, pacing and admission.
Use dense for repeated requests, quill for log writes and
hush for a finished tunnel end. Run the socket check separately
for each request in this control.

I alternated 30 runs each of FEAT-LIMITS-7 on blend and closing
Blood, with two workers. Closing Blood passed 30. Blend passed
28. These are all three failing sequences. Each row gives
the counts after four batches of 100 transfers in one process.

| Run and route | Descriptors besides sockets | Spare pipes |
| --- | --- | --- |
| 3 upstream | 21, 27, 31, 33 | 6, 9, 11, 12 |
| 17 upstream | 19, 23, 29, 31 | 5, 7, 10, 11 |
| 17 direct | 25, 31, 33, 35 | 8, 11, 12, 13 |

I sampled the descriptors roughly every 60 ms and matched
descriptors by pipe number. Standard output and standard error
point to the same pipe. With one socket left, all 1,305
samples from blend had nine fixed descriptors besides sockets,
including the two for output. There were zero to fourteen spare
pairs. All 1,301 samples from closing Blood had the same nine
and zero to two spare pairs.

Each worker owns its pipes. A loan takes an existing spare
first. Only a new pipe increases the count, up to 64 per
worker. A failed transfer discards the pipe. A clean return
keeps it only while the worker has fewer than eight spares.
The two workers therefore hold at most 16 spare pairs.
The counts can rise as well as fall between bursts.

Blend2 releases every spare when a worker ends a turn with
no clients. This saves idle descriptors and gives a stronger
bound of zero between bursts. The cost is opening the first
pipe again on the next large transfer. In the bulk transfer
test a spare is still available while the reverse direction
is open. The new assertion for the last close failed on the
old code with one spare and passed on blend2.

I repeated the same two-worker check 30 times on blend2.
All passed. All 1,303 samples with one socket had only the
two output descriptors pointing to a pipe. The other seven
descriptors were present in 1,302 of the samples. One sample
caught only three of them.

### Which work Go groups

Take the earlier single-core traces of the proxy under
saturation, with 64 clients sending 64 bytes each way.
Keep the socket reads in order of completion. The 45-byte
request and the 39-byte answer identify the two sockets.
Follow any duplicate descriptor. On each side count the
header, the 64 bytes of data and the end. Each of the six
counts matched the number of tunnels for every build.

How often do two successive reads do the same job? The table
gives the mean length of a run of reads of one kind. A read of
any of the other five kinds ends the run. Calls between reads
do not. The greedy trace comes from the later admission test
with the same load.

| Build | CONNECT | Answer | Data up | Data down | Client end | Server end |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Closing Blood | 1.15 | 1.16 | 1.19 | 1.19 | 1.18 | 1.18 |
| Go | 24.87 | 22.29 | 17.57 | 14.92 | 12.75 | 13.26 |
| Hush | 1.07 | 1.08 | 1.07 | 1.08 | 1.08 | 1.08 |
| Greedy | 24.70 | 16.97 | 14.52 | 13.83 | 12.01 | 9.90 |
| Wave | 21.14 | 18.63 | 18.93 | 17.17 | 12.92 | 10.57 |
| Spring | 32.14 | 23.42 | 62.33 | 61.79 | 17.57 | 15.00 |

Go groups work through the whole tunnel. Hush saves calls
but still switches tasks between almost every pair of reads.
Greedy reproduces much of the order in Go without a separate
acceptor. Spring goes further. This gives a test for the
laptop. If spring loses to Go too, growing these groups alone
is unlikely to close the gap. Tracing changes when the peers
can run, so the lengths are specific to these runs.

### How the log is written

A write count by itself misses a difference in scheduling.
Count consecutive writes to standard error on the same thread.
End the group at any other call by that thread. Include
start-up and shutdown.

| Build | Tunnels | Writes | Groups | Largest group | Groups per tunnel |
| --- | ---: | ---: | ---: | ---: | ---: |
| Closing Blood | 6,138 | 6,141 | 6,141 | 1 | 1.000 |
| Go | 6,641 | 6,644 | 130 | 126 | 0.020 |
| Hush | 6,675 | 5,767 | 5,766 | 2 | 0.864 |
| Wave | 7,041 | 552 | 550 | 2 | 0.078 |
| Spring | 7,168 | 464 | 464 | 1 | 0.065 |

Go's [log worker](../../internal/proxy/closing_log_linux.go)
sleeps for 5 ms after the queue goes from empty to non-empty.
It then takes the whole queue. The limit of 256 governs early
release of places, not the number of records written. Go still
writes a line at a time but averaged 51 writes in a row here.
Closing Blood switches between the tunnel and log for every
line. Hush saves a write only when several tunnels end in the
same turn. With many more admissions per wait, wave and spring
can gather many more records.

These runs wrote to a file under tracing. A pipe to another
process can also cost a wake of its reader. Count those
separately before attributing any of the time to logging.

### The cost at the other end of the pipe

Repeat without tracing. Give the worker a pipe for its output.
Pin a reader copying it to a file on a separate core. Use the
same clients, echo size and duration as above. Run 600/s, then
3,000/s, then saturation in the same process. Repeat with the
programs in reverse order. Count the reader's context switches,
both voluntary and involuntary. They approximate how often the
reader goes back to sleep. Count scheduled CPU time separately.
All 821,003 tunnels completed. The record and byte totals matched.
These are private VPS runs. Blend2 used the first profile from
before the change to the error response.

| One core | Reader switches per tunnel at 600/s | At 3,000/s | At saturation | Reader CPU µs per tunnel at saturation |
| --- | ---: | ---: | ---: | ---: |
| Closing Blood | 0.997 / 0.998 | 0.993 / 0.983 | 0.955 / 0.980 | 3.66 / 2.95 |
| Go | 0.270 / 0.267 | 0.061 / 0.063 | 0.015 / 0.013 | 0.59 / 0.56 |
| Blend | 0.981 / 0.992 | 0.936 / 0.952 | 0.096 / 0.108 | 1.07 / 1.33 |
| Blend2 | 0.987 / 0.995 | 0.990 / 0.951 | 0.094 / 0.097 | 1.23 / 1.38 |

At 600/s Go itself switched context 8.18 and 8.24 times per
tunnel against 5.98 and 5.98 for closing Blood. At saturation
both were below 0.04. Go loses the extra scheduling cost as
the rate rises. It also groups the work of the pipe reader
more tightly as the queue fills. Blend2 already saves most of
those switches on one core. On two it still costs the reader
0.397 and 0.313 switches per tunnel against Go's 0.063 and
0.034. The reader runs outside the proxy. Its own CPU cannot
explain the difference in proxy CPU.

On two cores the proxy itself switched 0.271 and 0.203 times
per tunnel for Go at saturation. Closing Blood switched 0.494
and 0.423 times and blend2 switched 0.641 and 0.449 times.
Check the cost of the handover on two cores in particular.
On one core at 600/s blend2 switched only 2.35 and 1.87 times
but spent 340 and 316 µs of CPU per tunnel against 147 and 149
for closing Blood. The active wait can be expensive on a
quiet, fast network. Compare the latency and its spread there.

### Can waiting for more lines help?

Try two changes separately in private builds with full LTO
and no profile. In the first keep lines until the first of
4 KiB, a 5 ms deadline or shutdown. Include the deadline in
the worker's next wait. Continue to flush on an error before
waiting for a handover. In the second keep new clients local
and stop after 32 accepts. Count at 3,000/s and saturation in
both orders. All 607,451 tunnels completed and the totals
matched again.

| Workers | Change | Reader switches per tunnel at 3,000/s | At saturation | Thousands of tunnels/s |
| ---: | --- | ---: | ---: | ---: |
| 1 | None | 0.904 / 0.977 | 0.113 / 0.094 | 20.2 / 18.5 |
| 1 | Hold lines | 0.066 / 0.069 | 0.057 / 0.058 | 19.4 / 17.0 |
| 1 | Keep local | 0.929 / 0.961 | 0.097 / 0.100 | 19.5 / 17.4 |
| 2 | None | 0.971 / 0.925 | 0.316 / 0.337 | 25.1 / 34.1 |
| 2 | Hold lines | 0.075 / 0.110 | 0.059 / 0.066 | 25.4 / 18.2 |
| 2 | Keep local | 0.957 / 0.961 | 0.287 / 0.381 | 29.4 / 23.0 |

Holding lines reproduced the saving for the reader at middle
load. It gave no consistent rate gain and delays the log.
Keeping clients local gave no clear winner either. Leave both
changes out. The evidence supports a scheduling advantage for
Go. It does not apportion the whole gap. Compare the combined
builds on the laptop before choosing the next change.

### A closed server and a lost answer

An orderly end before the first byte of an ordinary response
gave one 502 but used the token for a malformed response, even
on closing Blood. Both new builds use `connection_terminated`
as in the [response rules](../../README.md#response-handling).
The tests cover both routes and distinguish an empty answer
from a partial response head. CONNECT keeps its own rules.
The retry decision is unchanged.

### Three ways to check the idle server

The agreed deadline for seeing a close is the return of
the wait that delivered the client request. Check again in
every turn. Never replay the request. If the answer is lost,
return one 502 with `connection_terminated`. Compare two new
ways of meeting that deadline with the individual poll in
blend2.

* **Checks** looks ahead at up to 16 events from that wait.
  It takes the servers of idle pairs with a readable client.
  Poll two or more of them together with zero timeout. Record
  a quiet result on the pair for one use. Handle the events
  in their original order. Only a complete matching request
  spends that result in place of its individual poll. Leaving
  the run discards it. A new pair starts without one. A pair
  still waiting for a reply when the group starts has no
  result. Neither does a failed poll. There is no wait for
  more requests. This also works when the event list is full.
* **Saved events** first handles idle server events across the
  whole batch. It can then use silence as the result for an
  idle pair in that turn. With 511 or more events it keeps
  individual polls. The list holds 512 and the runtime can
  take one wake event out. Even in a shorter list a close
  may arrive during the scan. Drop this version.

In checks a test with 17 clients covers both sides of the
poll and the group boundary. A server which closes after
the wait but before the poll receives no request. Assuming
every server was quiet broke this assertion. When a server
closes just after the check there is one request, one 502
and the client can send a new request.

Trace zero-timeout polls on the VPS for two seconds of S1max
with one worker. Each column gives calls per successful
request. The three builds used the first profiles. The
request count excludes the warm-up. Tracing affects the
size of a group and the rate.

| Clients | Blend2 | Checks | Saved events |
| ---: | ---: | ---: | ---: |
| 16 | 0.9996 | 0.1240 | 0 |
| 64 | 0.9985 | 0.0997 | 0 |
| 512 | 0.9881 | 0.1067 | 0.9346 |

At 512 clients checks examined 47,650 sockets in 5,141
polls for 48,162 requests. Saved events hit the fallback
in 142 of 176 waits. It saved the least where the distance
to the relay was greatest.

### Random idle closes on loopback

Use a private network and one proxy core. Run a small Blood
server on another core. It answers a GET with two bytes.
After a complete answer it schedules a close with probability
0.02 and a uniform delay from 0 to 800 µs. A read event
cancels the timer. The server handles events before expiring
timers. Run oha through the proxy with 64 connections and
500,000 requests per build. Reverse the order for the next
500,000. The seeds were 9531 and 61227.

At saturation the number of cancelled timers varied with
the rate. Repeat at 40,000 requests/s to give each build
about the same number of closes. The first runs used the
initial profiles. The paced runs used the new profiles for
blend2 and checks. Each cell counts events per million
requests. The server's request count matched the number of
200s in all 18 runs. All other results were 502s. No client
errors were reported.

| Build | Idle closes at saturation | 502s | Idle closes at 40,000/s | 502s |
| --- | ---: | ---: | ---: | ---: |
| Closing Blood | 19,172 | 205 | 18,709 | 89 |
| Goose | 18,972 | 9,046 | 18,489 | 872 |
| Blend2 | 18,740 | 243 | 18,614 | 71 |
| Checks | 13,880 | 244 | 18,732 | 111 |
| Saved events | 18,566 | 713 | | |

Saved events gave 3.48 times the closing count at saturation.
Checks gave 1.19 times at saturation and 1.25 times at the
fixed rate. Both are below twice the closing count. The
fixed-rate comparison with blend2 itself was 111 against 71.
Keep checks separate for the race. Counts from a private
network cannot predict the error rate of another network.

| Change | Size of the opportunity | Risk |
| --- | --- | --- |
| Group idle checks | About nine tenths fewer polls at 512 clients | Medium. A close can cross more work before the send |
| Save events | No polls at 64 clients | Dropped. More than twice as many 502s at saturation |
| Release pipes on the last close | No spare descriptors on an empty worker | Low. A later burst needs a fresh pipe |
| Hold log lines up to 5 ms | About 93 % fewer reader switches at 3,000/s on one core | Dropped. Later logs and no consistent throughput gain |
| Accept 32 locally | Avoid a handover to another worker | Dropped. No consistent throughput gain |

### The next scouting race

Build in the Blood directory of each branch. The branch suffix
is the build name, except that both relays come from wave.
Use a private network and trusted peers for the relays and ink.
For ink run the same binary with `BLOOD_FLOOR_SETUP` set to 1,
6, 7 and 2 in turn. These add the names and counts, then
formatting, then the write to the keepalive control.

```sh
export BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20
# Blend 0e12b67c
blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/blend"
# Blend2 772e54f6
blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/blend2"
# Checks 1d2335be
blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/checks"
# Share 8ead6931
blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/share"
# Wave 1c40638a
blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/wave"
blood build proxy.floor.splice.main -o "$out/relay-single"
blood build proxy.floor.wave.main -o "$out/relay-wave"
# Spring 3e50aaa7
blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/spring"
# Greedy 3241e32f
blood build proxy.main --pgo use=proxy.profdata -o "$out/greedy"
# Dash 15cf1b4f
blood build proxy.main --pgo use=proxy.profdata -o "$out/dash"
# Ink a1b04e74
blood build proxy.floor.setup.main -o "$out/ink"
```

Compare blend2 with blend at S1max with 512 connections, S7,
S2max and the fixed rates on one and two cores. Compare checks
with blend2 at 16, 64 and 512 clients. Keep the paired p50,
p99, p99.9 and spread. Include a delayed path for the active
wait and for dash against greedy. Check S3, S4 and S6 after
the change to spare pipes.

Do wave and spring close the gap to Go on S2max? Compare the
relays on the same cores. Use ink to separate the costs of
accounting, formatting and writing. For share compare latency
beside bulk transfers and keep the bulk rate too.

Blend2 passed 352 ordinary tests and checks passed 353.
Both passed check, lint, nine KDC tests and 19 native checks.
All 245 wire checks passed with one worker and again with
two for each build. FEAT-RULE-67 did not apply. P2 FEAT-AUTH-10
still has no native check. Each saved profile used the first
run counted for each of the six loads. The compiler reported
no stale functions. Each rebuild matched the tested binary
byte for byte. Live checks and judgement remain for the
finalists.

## What remains after grouping tunnels, 1 January 2027

### Calls at saturation on one core

Use the same 64 clients, four source addresses and 64 bytes
each way as in [the earlier traces](#how-much-the-workers-group-together).
Add a trace of blend2 at `772e54f6`. The two seconds of traffic
start after the proxy starts. Count every thread from start
to exit. Join calls split by the tracer. Include every name
which reaches 0.01 per completed tunnel in any trace. The
total includes rarer calls as well. The [raw counts](s2max-calls.tsv)
give every name and the number of tunnels for each trace.

| Calls per tunnel | Go | Closing Blood | Greedy | Spring | Blend2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Tunnels | 6641 | 6138 | 6126 | 7168 | 7046 |
| `accept4` | 1.036 | 1.000 | 1.039 | 1.000 | 1.017 |
| `close` | 2.031 | 2.037 | 2.037 | 2.032 | 2.032 |
| `connect` | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| `epoll_ctl` | 2.080 | 4.000 | 4.000 | 2.020 | 2.043 |
| `epoll_pwait` | 0.143 | 0.000 | 0.000 | 0.000 | 0.000 |
| `epoll_pwait2` | 0.000 | 1.002 | 0.094 | 0.072 | 0.079 |
| `fcntl` | 0.052 | 0.001 | 0.001 | 0.001 | 0.001 |
| `futex` | 0.012 | 0.033 | 0.030 | 0.028 | 0.026 |
| `getpeername` | 0.020 | 0.000 | 0.000 | 0.000 | 0.000 |
| `getrandom` | 1.002 | 2.002 | 2.002 | 2.002 | 2.002 |
| `getsockname` | 0.020 | 0.000 | 0.000 | 0.000 | 0.000 |
| `getsockopt` | 0.020 | 0.001 | 0.001 | 0.001 | 0.001 |
| `mmap` | 0.005 | 0.016 | 0.016 | 0.014 | 0.014 |
| `mprotect` | 0.000 | 0.017 | 0.020 | 0.018 | 0.020 |
| `nanosleep` | 0.236 | 0.000 | 0.000 | 0.000 | 0.000 |
| `openat` | 0.002 | 0.039 | 0.039 | 0.033 | 0.034 |
| `poll` | 0.000 | 0.002 | 0.002 | 0.993 | 0.993 |
| `ppoll` | 2.311 | 0.000 | 0.000 | 0.000 | 0.000 |
| `read` | 6.014 | 0.071 | 0.072 | 2.061 | 2.062 |
| `recvfrom` | 0.000 | 6.000 | 6.000 | 4.000 | 4.000 |
| `rt_sigaction` | 0.018 | 0.002 | 0.002 | 0.002 | 0.002 |
| `rt_sigprocmask` | 0.004 | 2.006 | 2.006 | 0.005 | 0.005 |
| `sendto` | 0.000 | 4.000 | 4.000 | 4.000 | 4.000 |
| `setsockopt` | 6.090 | 5.001 | 5.001 | 5.001 | 5.001 |
| `shutdown` | 2.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| `socket` | 1.001 | 1.001 | 1.001 | 1.001 | 1.001 |
| `write` | 5.001 | 1.001 | 1.001 | 0.065 | 0.079 |
| All calls | 30.121 | 31.257 | 30.389 | 26.368 | 26.433 |

Greedy saves nearly a wait but still changes two watches
and masks and unmasks SIGPIPE for the log each time. Spring
and blend2 do away with most of those four calls. They check
the dial once and still make two calls to get random bytes.
Go makes one. Go also polls for socket errors, sets an extra
socket option and shuts down both directions. Its writes
include the four socket writes Blood makes with `sendto`.

Count the reads again by phase. Blend2 averaged 29.98
CONNECTs, 22.73 answers, 21.88 data reads up and 21.61
down in a row. At the ends the lengths were 18.07 for
the client and 13.50 for the server. Each of the six
counts was 7,046. All six groups are at least as large
as Go's in these traces.

### Whose sleep ends?

Take the number of threads reported woken by successful
`FUTEX_WAKE` calls across the same traces. This measures
direct wakes, including start and exit. It leaves out
wakes from socket readiness and the scheduler.

| Build | Wake calls | Threads woken | Woken per 1,000 tunnels |
| --- | ---: | ---: | ---: |
| Go | 39 | 37 | 5.6 |
| Closing Blood | 109 | 77 | 12.5 |
| Greedy | 101 | 56 | 9.1 |
| Spring | 109 | 75 | 10.5 |
| Blend2 | 97 | 57 | 8.1 |

For the other processes use voluntary switches as a measure
of how often a thread sleeps. This cannot tell which thread
woke it. Repeat without tracing in a private network for
five seconds per build in each order. Give the reader of
standard error its own core. The upstream has two and the
proxy one. The generator and the proxy log agreed on all
926,905 tunnels and on the byte totals. No errors or missed
arrivals. Count all threads through the process file system.

| Switches per tunnel | Proxy voluntary | Proxy involuntary | Log reader voluntary | Upstream voluntary |
| --- | ---: | ---: | ---: | ---: |
| Go | .014 / .012 | .019 / .018 | .017 / .018 | 1.61 / 1.51 |
| Closing Blood | .020 / .005 | .016 / .016 | .942 / .959 | 2.19 / 2.78 |
| Greedy | .006 / .007 | .014 / .013 | .925 / .949 | 1.18 / 1.12 |
| Spring | .018 / .011 | .019 / .010 | .098 / .096 | 1.67 / 1.47 |
| Blend2 | .004 / .010 | .014 / .015 | .100 / .110 | 1.45 / 1.21 |

Go still groups output more tightly. Greedy saves switches
upstream but wakes the reader almost once per tunnel. No
such gap remains inside the proxy. The low switch count
also means little time can be saved just by cutting sleeps
at saturation. Light traffic is different.

### Where to look next, in order

The VPS refused the hardware counters. The following times
come from user and system ticks in the same runs, 100 ticks
a second. They include the whole proxy. Variation on the
shared machine rules out ranking nearby rates by these times.

| µs per tunnel | Program | Kernel |
| --- | ---: | ---: |
| Go | 7.75 / 7.20 | 38.39 / 40.92 |
| Closing Blood | 9.28 / 9.29 | 47.40 / 58.09 |
| Greedy | 8.48 / 8.64 | 44.72 / 48.63 |
| Spring | 6.25 / 5.63 | 43.78 / 37.74 |
| Blend2 | 5.87 / 6.11 | 41.60 / 41.83 |

1. Kernel work per socket. Both newer builds already make
   fewer calls than Go. The kernel still takes about seven
   times as much CPU as their own code. Separate TCP setup,
   data transfer, notifications and close on Bravo.
2. Instruction delivery. The earlier [Bravo counts](../../docs/plans/port-comparison/kernel-side.md)
   put whole at 486,000 kernel and 78,100 program cycles per
   tunnel. Stalls waiting for code reached 335,000 and 56,100
   cycles respectively. These overlap other work. Check how
   far grouping the phases reduces misses in each half.
3. Output and scheduling. The reader difference is large for
   greedy. Spring and blend2 have removed most of it. Holding
   logs longer already failed to give a consistent gain.
   Further direct wakes inside the proxy are rare.

Count Go, greedy, spring and blend2 with the same S2max
on Bravo. Use closing Blood as a control. Count cycles,
instructions and L2 instruction misses in the kernel and
program separately. Count scheduler wake-ups by target if
available. No earlier fixed-rate count gives this split
for the new builds.

### Three ideas still to try

**Overlap a warm login and a dial.** Today the dial starts
after the token. The latter took 33,223 program instructions
on closing Blood. After the route, admission and warm ticket
checks, start the non-blocking dial to the configured proxy
before issuing the token. Send nothing until both succeed.
Keep the original deadlines, failure priority and refusal
rules. Drop the socket on failure. Check delayed S2. High risk.

**Let two workers issue from one warm ticket concurrently.**
Greedy needed 208 wake writes from the token task in 5,134
two-worker tunnels. Today one guard covers the whole issue.
Try a separate library context per worker. Keep the existing
shared admission, time reservations and generation checks.
Discard a result if its reservation fails or the generation
changes. Check contention and S2max on two cores. High risk.

**Give a numeric upstream a single-address dial.** Splitting
the same address cost 828 instructions per tunnel. Parse it
once in the configuration and carry its socket address by
value. Avoid both the temporary address list and the copy
of the target for this route. Keep the existing dial clock,
socket options and error handling. Names and direct routes
still take the general path. Small opportunity and low risk.

### Builds for the counters

Use Go `cf11a86c`, closing Blood `d9168012`, greedy
`3241e32f`, spring `3e50aaa7` and blend2 `772e54f6`. Use the
release commands above with `BLOOD_CPU=x86-64-v2` for Bravo.
Closing Blood has the same flags as greedy. All four Blood
builds use 0.0.28. As before the compiler reports stale
functions with the change of processor. There were five,
five, four and five respectively. Each build completed 150
tunnels with the right byte counts. Build Go at the root.

```sh
CGO_ENABLED=0 GOAMD64=v2 go build -trimpath -ldflags '-s -w' -o "$out/go" .
```

### Waiting for a quick answer

On gaps at `a69782fb` each repeated exchange learns from the
gap between a complete request and its answer. Three gaps
over 60 µs in a row stop the prediction. One shorter gap
or a gap of exactly 60 µs brings it back. The worker counts
how many quick answers it expects. Completing the answer or
returning the pair to the ordinary session removes its vote.
A short write never casts a vote.

Use one score when this count is positive and another when
it is zero. Keep the existing rules for opening, sampling
and stopping a window. A gap on one connection can still
be filled by another. There is no assumption about the
spacing of requests or the order of the clients.

To count the opportunity, use the old rule to run the loop
and calculate the new decision alongside it. Give the new
scores only the outcomes of windows they would have opened.
Count a hit after at least one empty poll, a miss after
the full 60 µs. Omit immediate events, interrupted windows
and waits shortened by deadlines. The counts include
warm-up. Each run had 64 connections, 1 KiB answers and two
seconds of measured traffic. All 82,000 measured requests
completed without missed arrivals or errors.

| Requests/s | Added delay | Hits | Misses | Hits skipped | Misses skipped |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 3,000 | None | 6,688 | 6,514 | 117 | 5,439 |
| 16,000 | None | 66,170 | 1,606 | 0 | 0 |
| 16,000 | None | 56,947 | 1,218 | 0 | 0 |
| 3,000 | 1 ms | 184 | 202 | 2 | 4 |

At 3,000/s the new rule would have avoided 83 % of the
misses at the cost of 1.7 and 2.5 % of the hits. At 16,000/s
even with no quick answer due, 95 to 96 % of the sampled
windows caught an event. The rule kept every one. It gives
no reason to expect a CPU saving at that rate. The delayed
path already spends most of the time asleep.

This comparison cannot tell how the traffic would have
changed after the first different wait. In particular it
cannot establish that the median holds.

Run the new decision itself in a separate build with
counters. Keep the same conditions. All 38,000 measured
requests completed. Count hits by the gap from entering
the wait. The last bin includes events at the deadline.
The last two columns give time spent polling across these
windows, including warm-up.

| Requests/s | Quick answer due | Under 15 µs | 15 to 30 | 30 to 45 | 45 and up | Misses | Hit ms | Miss ms |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3,000 | No | 138 | 42 | 13 | 4 | 812 | 2.6 | 48.8 |
| 3,000 | Yes | 1,760 | 2,102 | 1,110 | 141 | 409 | 110.7 | 24.6 |
| 16,000 | No | 933 | 2,479 | 13,694 | 9,291 | 1,542 | 1,092.2 | 92.7 |
| 16,000 | Yes | 27,766 | 2,048 | 454 | 375 | 139 | 302.8 | 8.4 |

At 16,000/s misses cost only 6.8 % of this polling time.
Most of the cost came from waiting for events that did
arrive. Cutting the window to 30 µs with no quick answer
due would have missed 22,985 of 26,397 hits in that class.
Keep the full window for now. Check the median on the laptop
at both rates and with irregular arrivals before drawing a
conclusion about latency.

### Two independent branches of blend2

* `compete/blood-ceiling-gaps` at `5d5477d5` changes the wait
  on 0.0.28. It keeps the individual idle check. The gain
  to test is fewer empty windows at sparse loads. The risk
  is a slower wake after the traffic changes.
* `compete/blood-ceiling-0030` at `bf34a4fc` merges
  `compete/blood-0030` at `09a36028` with blend2 at
  `772e54f6`. It keeps the original wait. The service for
  raw descriptors now reaches the new paths too. The two
  test pollers move separately and the ring relay claims
  accepted sockets. All existing race heads stay as they were.

Build each from its Blood directory.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/gaps"
BLOOD_TOOLCHAIN=0.0.30 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/blend2-0030"
```

Each profile used one run of each of the six loads. Neither
compiler found stale functions on its own target. Both
rebuilds matched the tested binaries byte for byte. Gaps
passed 355 ordinary tests. Blend2 on 0.0.30 passed 353.
Both passed check, lint and all nine KDC tests.

Both passed 19 native checks. FEAT-RULE-67 did not apply
and P2 FEAT-AUTH-10 still has no native check. The 0.0.30
build passed all 245 wire checks with one and two workers.
Gaps passed 245 with two workers. Its first one-worker run
passed 244. FEAT-RULE-31 returned 500 where 503 was expected.
The rule passed alone and the full one-worker run then passed
245 on the same binary. Five further runs of the case on
gaps and five on blend2 all passed. The first failure remains
unexplained. Live checks and judgement remain for the finalists.

## Night race on one core

The first four parts on the laptop had eight blocks and 955
valid rows. Each entry is a ratio to closing Blood in the same
part. For a percentile take the median of the percentiles in
250 ms pieces. Lower times and CPU are better. The two sets of
tunnel rates had different opponents.

| Measure | Go | Goose | Awake | Blend | Blend2 | Checks | Wave | Spring |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| S2max, tunnel set | 1.34 | 1.08 | | | 1.35 | | 1.33 | 1.36 |
| S2max, mixed set | | 1.08 | 1.11 | 1.35 | 1.36 | 1.34 | | |
| S1max, 16 connections | | 1.06 | 1.06 | 1.08 | 1.09 | 1.11 | | |
| S1max, 512 connections | | 1.18 | | 1.14 | 1.19 | 1.25 | | |
| S1 light median / p99 | | .98 / .97 | .83 / .95 | .83 / .93 | .83 / .93 | .83 / .93 | | |
| S1 middle median / p99 | | 1.01 / 1.00 | .75 / .83 | .75 / .82 | .76 / .83 | .75 / .82 | | |
| S1 high median / p99 | | .66 / .54 | .44 / .46 | .46 / .43 | .45 / .43 | .45 / .31 | | |
| S2 light median / CPU | | .95 / .88 | .91 / 1.76 | .90 / 1.75 | .91 / 1.75 | .90 / 1.75 | | |
| S2 middle median / p99 / CPU | .95 / 1.00 / 1.01 | .90 / .95 / .97 | .84 / .92 / 1.25 | .86 / .94 / 1.22 | .85 / .94 / 1.25 | .86 / .92 / 1.22 | .92 / .94 / .98 | .91 / .96 / .99 |

* Keep checks. Against blend2 its rate at 512 connections was
  1.043 with a 95 % interval of 1.03 to 1.07. At 16 it was
  1.02 with an interval of 0.98 to 1.07. The earlier relay at
  1.28 against 1.25 here suggests about 2.4 % left at 512.
  At 16 both reached 1.11, about 182,000 requests/s. These
  relay comparisons cross races.
* Without a proxy the S1 light and middle medians were 149 and
  136 µs. Blend2 took 1.31 times as long at both rates, about
  46 and 42 µs extra. Goose took 1.52 and 1.76 times as long.
* Spring against Go at S2max was 1.02 with an interval of 0.99
  to 1.04. A lead remains unproved. Closing Blood did about
  13,300 tunnels/s. Spring did about 18,100. Matching the
  19,500/s single relay would take another 7.8 %. Blend2
  would need about 8.6 % in the tunnel set.
* In the ink controls the relay kept 94.6 % of its rate with
  TCP keep-alive, 93.9 % with names and counts, 92.5 % after
  formatting the line and 74.0 % with one write per tunnel.
  Writing each line separately cost 18.5 percentage points.
  Retain the grouped writes. Dash could not be separated from
  greedy. Leave it out.
* At light load the median fell by 17 % on requests and 10 %
  on tunnels. CPU rose by 24 % and 75 %. This is the first
  place to look for less work.
* The same sources on Blood 0.0.28 and 0.0.30 gave no
  separable difference on closing Blood or whole. The lab
  switched new builds to 0.0.30 after this comparison.

## The combined candidate

The profile on `compete/blood-ceiling-candidate` is in `e0e23bf3`. Build
from its Blood directory.

```sh
BLOOD_TOOLCHAIN=0.0.30 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/candidate"
```

The profile takes one run from each of the six training loads.
Two S2 profiles arrived and only the first went into the merge.
The compiler reported zero stale functions. The second build
from the saved profile matched byte for byte.

Start with blend2. Keep the two sockets on one worker. Hold a
place from acceptance through any handover until close. Take at
most 64 clients per visit to the listener. Offer alternate
eligible clients to the next worker as a group. When the
listener is shared, put the local sockets on the poller and
post the group before starting local reads. A worker alone
and a worker receiving the group can read once straight away
after registering the watch. Check the deadline on delivery.
No new queue or flag is needed. A test of the first version
found that the accepting worker had already read its client
before the next turn. With a full group it could have served
32 local requests before posting.

Keep short repeated HTTP exchanges in a compact row per
connection. Reuse the two head patterns only on a full match.
Keep the body from this answer. Give the ordinary session the
timers, counters, bytes and any pending reply back on a miss.
Use [checks](#three-ways-to-check-the-idle-server) to poll up
to 16 idle servers together. Stop the group before a listener
or worker wake so that the result never spans a batch of new
clients. The test found a mark beyond the listener before this
change. A single check still covers a client without a mark.

Keep the bounded [wait](#waiting-for-a-quick-answer) with two
scores. A vote lasts from the complete write to the response
or the end of the run. Keep the pause on delayed CONNECT
answers. Limit how far the sender can get ahead of a slow
reader. Lend pipes to busy streams. Return unused pipes when
the worker loses its last client. Write the completed tunnel
records together before the next wait and on exit.

### The earlier failure of FEAT-RULE-31

The failure on gaps was in the longest wait case. It lasted
7.446 s. A request during the pause got 500 instead of 503.
The same subcase passed 50 times on closing Blood with one
worker.

The guard has to distinguish a value it still cannot use
from a new one subject to the pause. Without a ticket it
returns 500 if the file is unavailable and 503 if the new
value can be read but the pause still holds. The reader
discards an answer that takes 250 ms or longer. The guard
and reader are unchanged from closing Blood.

Run that subcase in a private network with a controlled file
delay. At 10 ms both closing Blood and gaps passed. At 310 ms
both gave the original 500 at the same check. The case took
7.312 s on closing Blood and 7.354 s on gaps. No delay was
added in the ordinary suites. This reproduces the symptom
on the old binary and explains the status. There was no
file timing in the original run to establish its cause.
Keep the limit and the two responses.

Repeat the whole rule 50 times with one worker on each
release binary. Use five separate networks at once per
build. All 450 cases passed on the candidate and all 450
on closing Blood. The longest wait case ranged from 7.026
to 7.252 s on the candidate and 7.039 to 7.274 s on closing
Blood. Its medians were 7.107 and 7.105 s.

### Checks on the release

The lab check passed, with zero lint findings. All 359
ordinary tests and nine KDC tests passed. The wire suites
passed 245 demands each with one and two workers, 691 cases
each. All 19 available native checks passed. FEAT-RULE-67
did not apply. P2 FEAT-AUTH-10 still has no native check.

On the first run all ten [live process checks](tools/process_checks.py)
passed on the release binary, including slow uploads,
timeouts under load, TLS 1.3 and forced shutdown. A further
test change at `1e350495` exercised a group of ready clients
through the worker and put a wake in the middle of a group.
All 359 tests passed again without the verdict cache. The
release binary stayed identical.

Run the release under `lab trace` with `-known none` and
seeds 1, 2, 3, 17 and 42. Each seed gave 314 tunnel and 116
breaker scenarios. The judge accepted all 2,150 with no
undecided cases or tool errors.

### Idle closes with the combined worker

Repeat the [random close comparison](#random-idle-closes-on-loopback)
with the candidate. At saturation the first two seeds gave
282 lost answers for the candidate and 148 for closing Blood
in a million requests each. Add six pairs and include all
eight in the count. The extra seeds were 423, 811, 1051,
3749, 8003 and 9391. Start four pairs with each build.

At the fixed rate use the original two seeds. Repeat with
another 400 requests/s on new connections. All 10,000 extra
requests on each build succeeded. The server counts matched
the 200s throughout. Clients reported no other errors.

| Load | Requests on 64 persistent connections per build | Idle closes, closing / candidate | 502s, closing / candidate | Candidate / closing |
| --- | ---: | ---: | ---: | ---: |
| Saturated | 4,000,000 | 74,552 / 75,018 | 705 / 927 | 1.31 |
| 40,000/s | 1,000,000 | 18,606 / 18,576 | 75 / 40 | 0.53 |
| 40,000/s with new clients | 1,000,000 | 18,642 / 18,733 | 65 / 61 | 0.94 |

Two half-million pairs exceeded twice the closing count
at saturation, 152 against 56 and 146 against 67. The
pooled count was 232 per million against 176. It meets
the agreed limit of twice the pooled closing count. These
are artificial closes on loopback. Neither the absolute
count nor the direction of the change at a fixed rate
should be assumed on another network.

### Night race with two cores

Eight laptop blocks. Each entry is the median ratio to
closing Blood in the same block.

| Rate | Go | Goose | Wave | Spring | Blend | Blend2 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| S1max | .93 | 1.09 | 1.04 | 1.05 | 1.22 | 1.25 |
| S2max | 1.25 | 1.08 | 1.20 | 1.24 | 1.17 | 1.19 |

For requests the intervals were 1.15 to 1.29 for blend and
0.93 to 1.35 for blend2. Against Goose, blend2 reached
1.14 with an interval of 0.90 to 1.15. Its light median,
p99 and CPU were 0.86, 0.97 and 1.40 of closing Blood.

For tunnels blend2 reached 0.947 of Go with an interval of
0.91 to 0.98. Spring reached 0.983 with an interval of
0.97 to 1.02. CPU per tunnel was 1.08 and 1.05 times Go
respectively. At the middle rate the median, p99 and CPU
of blend2 were 0.87, 0.91 and 1.29 of closing Blood.

### Where two workers spend their time

Run four sets of S2max on the VPS. Give the proxy one or
two cores. Pin the upstream, generator and log reader to
other cores. Use 64 clients, 64 bytes each way and a pipe
for the log. Alternate the order. Count the proxy threads
with perf stat from before the generator starts to its
exit. Divide each count by completed tunnels. Each cell
is the median of the four counts per tunnel. U and K are
the program and kernel. The last column sums the time
runnable threads waited for CPU across the process.

| Cores | Build | Tunnels | Instructions U / K, thousands | Cycles U / K, thousands | Cache misses | Switches | CPU µs | Run queue µs |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | Go | 111,040 | 39.6 / 203.5 | 35.4 / 220.8 | 2,465 | .078 | 66.7 | 5.36 |
| 1 | Spring | 124,028 | 56.3 / 198.8 | 27.4 / 210.2 | 2,414 | .021 | 60.7 | 1.50 |
| 1 | Blend2 | 118,857 | 56.4 / 199.4 | 27.9 / 207.9 | 2,595 | .021 | 61.2 | 1.39 |
| 1 | Candidate | 121,712 | 55.5 / 199.0 | 27.5 / 221.1 | 2,313 | .022 | 63.4 | 1.65 |
| 2 | Go | 144,011 | 41.0 / 205.7 | 52.1 / 270.3 | 3,140 | .122 | 84.9 | 22.32 |
| 2 | Spring | 172,392 | 58.1 / 203.8 | 36.0 / 244.9 | 3,289 | .195 | 76.4 | 7.35 |
| 2 | Blend2 | 162,321 | 59.6 / 206.7 | 40.6 / 266.6 | 3,613 | .233 | 81.6 | 7.83 |
| 2 | Candidate | 168,058 | 58.3 / 205.8 | 39.8 / 231.2 | 3,459 | .228 | 75.3 | 9.17 |

Treat these as counts from the virtual machine. Other work
on the shared host can alter the clocks. The laptop lead
of Go did not repeat here. Go spent more time runnable than
either Blood worker design. The two Blood builds within a
percent of each other in instructions on one core separate
on two. Blend2 took 4,400 more instructions and about
26,000 more cycles per tunnel than spring. Most of the
extra cycles were in the kernel.

Count the work of blend2 separately on 0.0.30. Add counters
to each worker and print them at exit. Use the same profile.
The compiler dropped ten stale functions. Use these runs
to count events, not to compare rates.

| Count | One worker | Two workers |
| --- | ---: | ---: |
| Completed tunnels in four runs | 144,372 | 216,679 |
| Events per turn | 58.82 | 7.57 |
| Turns per tunnel | .125 | 1.142 |
| Listener events per tunnel | .082 | .356 |
| Missed first attempts at the accept lock per tunnel | 0 | .033 |
| New clients sent to another worker | 0 | 66,346 |
| Groups posted | 0 | 31,228 |
| Token requests sent to the guard task | 256 | 16,380 |
| Batches of log lines per tunnel | .092 | .369 |
| Time actively polling per tunnel, ns | 3 | 54 |

A two-worker group carried only 2.12 clients on average.
The receiving worker has to wake and take the group even
when the listener has already woken it. About 7.6 % of
requests also used the guard task. The first 64 requests
per run account for all such calls on a sole worker.
The recorded time after an empty poll is below 0.1 % of
the CPU time at saturation. This counter omits immediate
returns and interruptions. Check the effect of turning
off polling as well as that of keeping clients local.

### Isolating the work of admission

Take five private builds of the same worker on 0.0.30.
Use the same counters in all five, full LTO and no profile.
Use the two-core S2max above, alternating the order over six
sets. With local admission keep each accepted client on the
accepting worker. With blocking waits bypass the active wait.
The shorter local batch changes only the limit from 64 to
eight. The two workers still watch the same listener.

| Admission | Wait | Limit | Tunnels | Instructions per tunnel | Cache misses | Turns per tunnel | Groups posted per tunnel | CPU µs |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Split | Adaptive | 64 | 313,082 | 264,285 | 3,196 | .353 | .110 | 69.5 |
| Local | Adaptive | 64 | 328,273 | 266,611 | 3,024 | .622 | 0 | 68.7 |
| Split | Blocking | 64 | 298,513 | 265,171 | 3,441 | .410 | .110 | 73.5 |
| Local | Blocking | 64 | 346,104 | 266,552 | 2,824 | .644 | 0 | 63.8 |
| Local | Adaptive | 8 | 346,331 | 267,011 | 2,913 | .677 | 0 | 64.6 |

Use paired ratios within each set. With blocking waits,
keeping clients local gave 16 % more tunnels, 19 % fewer
cache misses and 14 % fewer cycles. It won all six pairs
despite doing about the same number of instructions. With
adaptive waits, keeping clients local at the same limit
gave 1.6 % more tunnels, 4.5 % fewer misses and much the
same cycles. Blocking alone on the split worker lost 5 %.
The wait changes the timing of the handover even where it
spends little time polling.

The local limit of eight against the adaptive split worker
gave 7.7 % more tunnels, 7 % fewer cache misses and 9.9 %
fewer cycles. It won five of six pairs. The busiest worker
issued a median 55 % of the tokens, against 54 % on the
split worker. This points to the work of moving new clients
between workers and the size of the burst. Neither the
number of turns nor the rate of calls to the guard explains
the ordering. The local worker with a limit of eight used
more of both. The VPS cannot establish that the same cost
accounts for exactly five points on the laptop.

The next comparison I would make is local admission with
a short batch and the first read, like spring, on a shared
listener only. Keep the candidate's single-worker path.
Check the split of long-lived connections too. At the
measured gap the opportunity is about 5 % of two-core
tunnel rate. The risk is an uneven split after a burst.

### When the last client leaves

Gaps separates quick replies on repeated requests. A new
tunnel never casts a vote. On a fast path a worker can catch
several events during setup and transfer. They keep its
score high even after the last socket closes.

Compare two private builds with full LTO, counters and no
profile. In the second one sleep straight away when the
worker has no clients. Give each a single core. Run four
times at each rate on the VPS for two seconds each. Reverse
the order in each pair. The two builds completed all 57,600
tunnels with 64 bytes in each direction and matching logs.
There were no missed arrivals.

Count windows opened with no clients. A hit needs at least
one empty poll first. A miss uses all 60 µs. Do not count
immediate events or interrupted or shortened windows. The
CPU figures are medians of four runs in µs per tunnel.

| Tunnels/s | Hits | Misses | Miss time per tunnel, µs | CPU as built | CPU sleeping |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 600 | 0 | 4,551 | 57.0 | 323.7 | 258.5 |
| 3,000 | 430 | 18,673 | 46.8 | 190.9 | 151.3 |

Record the delay in the last two runs at each rate. These
are whole runs on the shared machine. The laptop measures
the steady percentiles separately.

| Tunnels/s | Median ms as built | Median ms sleeping | p99 ms as built | p99 ms sleeping |
| ---: | ---: | ---: | ---: | ---: |
| 600 | .370 / .386 | .388 / .353 | 1.038 / 1.014 | 1.241 / 1.585 |
| 3,000 | .241 / .205 | .230 / .234 | 3.645 / 3.269 | 3.891 / 2.433 |

Sleeping saved about a fifth of the CPU at both rates here.
The p99 at 600/s rose in both orders. The worker may also
share its core with another task. A count of missed windows
does not measure the cost of waking. Leave this change out
of the candidate.

### Rest as a separate variant

Use `compete/blood-ceiling-rest` at `8180cef3`. Build from
its Blood directory.

```sh
BLOOD_TOOLCHAIN=0.0.30 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/rest"
```

With no clients the worker blocks on the poller until an
event or the next deadline. It keeps both scores. Skipping
an empty window also removes a possible miss from the score.
Count this feedback in the private runs above. When at least
one client remained, the candidate had 20,296 hits and
2,566 misses at 600/s. Rest had 20,810 and 2,692. At 3,000/s
the counts were 95,890 and 3,026 against 104,279 and 3,309.
The fraction of hits stayed near 89 % and 97 % respectively.
The absolute number of waits grew.

Compare the release builds with one client that opens the
next tunnel straight away. Reverse the order for the second
run. The table gives raw milliseconds from two seconds per
build. All tunnels completed and the logs matched.

| Cores | Candidate median | Rest median | Candidate p99 | Rest p99 |
| ---: | ---: | ---: | ---: | ---: |
| 1 | .140 / .109 | .114 / .136 | .441 / .351 | .355 / .476 |
| 2 | .123 / .127 | .113 / .124 | .404 / .398 | .347 / .413 |

There is no clear winner here. Race the pair on both core
counts with irregular arrivals, the usual 600 and 3,000 per
second, an intermediate rate and a single serial client.
Measure the median, p99 and their difference before CPU.
Keep the candidate if sleeping costs latency.

The profile again uses one run from each load. There were
no stale functions and the second build matched. Rest passed
359 ordinary tests, nine KDC tests, the lab check, 19 native
checks and 245 wire demands on each worker count. It passed
ten extra runs of FEAT-LIMITS-7 on two workers. On the first
two seeds of the idle close check it gave 100 lost answers
at 40,000/s and 229 at saturation per million requests.
Closing Blood gave 75 and 148 in the corresponding runs.

### A limit in the live checks

Rest passed eight of the ten process checks on its first
run. The clock test needs a busy core. It got 51 % while
other checks ran. It passed alone at 101 %. The second
failure was a timeout in `early`. It repeated alone.

Run the whole unmodified `early` check seven more times on
each binary. Use the default worker count three times, one
and two workers once each and observe TCP queues twice.
Closing Blood passed six times, the candidate three and
Rest two. All failures were in the large reply part of the
check, including two during shutdown. The other parts of
the check up to that point passed.

Isolate the ordinary large reply with one worker. Keep the
same 6 MiB. In nine runs closing Blood timed out once,
the candidate five times and Rest three. In a separate
control with no proxy the same exchange timed out in all
three runs. [HTTP-20](../../lab/spec/rules/http.md#http-20-do-not-hang-with-a-client-that-reads-late)
leaves this last case undecided. The check covers more than
the wire rule. Keep it unchanged.

On the candidate the pacing limit lifted on time. The
send queue grew from about 104 kB to 2.6 MB. The application
holds at most 512 KiB in that direction. In a stalled
exchange both receive buffers stayed at 128 KiB and the
server send buffer at 64 KiB. Together they could not take
the answer. In a successful exchange the receive buffer
facing the server grew to 6 MiB. The timing of the limit
on that growth matters.

Compare three private changes to when the worker holds
the server receive buffer at its present size. Repeat the
isolated check another 12 times. For the memory column run
four short S6 blocks with 64 slow readers and 3,000 small
requests/s. Give the range of peaks. These are VPS samples.

| Rule | Timeouts in 12 | S6 peak, MiB |
| --- | ---: | ---: |
| Closing Blood | | 22 to 23 |
| Candidate | 4 | 20 to 22 |
| Wait for 64 KiB or a full client allowance | 2 | 40 to 56 |
| Wait for a full client allowance | 0 | 66 to 71 |
| Leave growth to Linux | 0 | 65 to 70 |

Both changes with no timeouts also passed four runs each
of the full `early` check. Neither guarantees room for every
answer. Both spent about 48 MiB more in the short S6.
The race uses a longer run. I would try leaving growth to
Linux first if there is room under the 128 MiB limit.
Neither change is in the candidate or Rest. Use both builds
only for scouting until this check is settled.

### What I would still try

| Order | Change | Estimate | Risk |
| ---: | --- | --- | --- |
| 1 | Keep a short batch of clients on the accepting worker and read straight away | About 5 % more tunnels on two cores. No change on one. | Medium. Check the split of long connections and the tail after a burst. |
| 2 | Rest when the last client leaves | 10 to 20 % less CPU at 600 tunnels/s. Little rate gain at saturation. | Low for correctness. Check the tail on sparse and irregular arrivals. |
| 3 | Stop counting a quick reply after a whole empty window | 0 to 5 % less CPU on mixed slow and fast replies and little on either load alone. | Medium. Expiring votes together needs care when they end. |
| 4 | Parse the configured numeric address once | Under 0.5 % on tunnel rate. About 828 instructions per tunnel. | Low. Check errors and timeouts. |
| 5 | Overlap a warm token and a dial | 0 to 2 % off the local median. The overlap cannot save more than the shorter step. | High. Keep the original refusal and deadline rules. |
| 6 | Issue concurrently from a shared warm ticket | Under 2 % on two cores. Little on one. | High. Only 7.6 % of tunnels called the guard on two cores and those calls did not track the rate. |

Race Rest alongside the candidate. Leave share open until
the bulk result comes in. I would spend one more round on
two-core admission and the slow-reader trade. I would
defer the other ideas unless the mixed or delayed loads
point to one of them. Check overload, memory and the live
results before asking another language to adopt the design.

## Short tunnels on Bravo

One proxy core, 64 clients and 64 bytes each way. The lab
counted pairs of runs. The bare relay accepts a connection,
dials the server, sends CONNECT with a token, makes four
transfers and closes. The last row also turns off quick
acknowledgements upstream. Counts are thousands per tunnel
apart from calls. Totals and parts were rounded separately.

| Build | Cycles | Program | Kernel | Program instructions | Program cycles waiting for code | System calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Blend2 | 538.6 | 68.1 | 470.4 | 59.8 | 46.6 | 26.7 |
| Spring | 548.9 | 69.4 | 479.5 | 59.9 | 47.5 | 26.5 |
| Closing Blood | 596.0 | 97.8 | 498.2 | 80.6 | 70.6 | 31.5 |
| Go | 547.1 | 68.8 | 478.2 | 48.3 | 47.2 | 34.1 |
| Splice | 502.5 | 50.9 | 451.6 | 43.3 | 34.8 | 24.3 |
| Bare relay | 426.5 | 5.42 | 421.1 | 1.17 | 4.05 | 17.9 |
| Bare relay with quick ACKs off | 424.5 | 5.62 | 418.9 | 1.19 | 4.23 | 19.0 |

The gap to the second bare relay is about 114,100 cycles.
At the same clock, spending only those 424,500 cycles would
give 27 % more tunnels. This is a local bound for this way
of doing the work. On Bravo about 75,000 cycles go to the
firewall and connection tracking and 13,000 to 19,000 to
AppArmor. Do not apply that ratio to the laptop.

### Where the splice lead went

It showed in the race. Relay-single at `1c40638a` is the
splice entry. It reached 19,500 tunnels/s on the laptop.
Blend2 reached about 18,000 and spring 18,100. Matching
the relay would take about 8 % more tunnels. These rates
come from different parts of the night race. On Bravo the
ratio of total cycles for blend2 to splice is 1.072. The
rounded rows differ by 36,100 cycles. The lab reported 34,900
in its summary. The raw pairs would be needed to reconcile
these. The rows put 17,200 in the program and 18,800 in
the kernel.

There is no pipe transfer to copy from the relay for this
load. In `Pump.read` a CONNECT head leaves the bulk flag
clear. A tunnel read must bring at least 16 KiB before the
next read can borrow a pipe. Each direction has only 64
bytes. Both programs use ordinary reads and writes here.
Both issue a fresh token. Only the proxy has the full
session, its deadlines, keepalive and the tunnel log.

Apply the measured ink ratios to 19,500/s. Adding keepalive
gave about 18,450/s. Adding names and counts gave 18,310/s,
then formatting 18,040/s. These controls cover most of the
distance in rate before writing a line. They do not measure
the marginal cost on blend2. In particular the full worker
can admit and log in groups. Keep these duties. The single
write for each tunnel cost the relay a further 3,600/s.

### What can still move on one core

The program spent about 62,500 cycles above the bare relay.
Samples charged about 42,000 cycles in all to our code,
13,500 to the Kerberos library and 12,000 to libc. The
46,600 cycles waiting for code overlap these charges. They
are 68 % of program cycles and 8.7 % of all cycles. Even
recovering a quarter of them would buy only about 2.2 %
more tunnels if nothing else changed.

The kernel spent about 51,500 extra cycles. The largest
differences were sends at 15,000, options at 11,000 and
waits and random numbers together at 8,000. Connect and
socket each added 4,000. Receive added 3,500, poll 3,200
and changes to watches 3,100. The cost of the same call
can differ. The counts do not establish why. Leave the
required socket settings and the library's random source
alone.

The next two trials would be short local admission on two
cores and the order of the hot functions on one. The table
gives estimates for a new experiment. Use 18,000/s as the
one-core reference. For p50 and p99 use the steady figures
at 600 and 3,000/s. A percentage is a possible reduction.
These are budgets to decide which experiments to run. The
time waiting for code cannot predict a percentile.

| Trial | More tunnels/s | p50 | p99 | Risk |
| --- | ---: | ---: | ---: | --- |
| Accept up to eight locally and read at once | About 5 % on two cores, none on one | 0 to 2 % | No gain assumed | Medium. Watch uneven splits. |
| Place the common functions together using a profile | 0 to 360 | 0 to 1 % | 0 to 2 % | Low. Measure instruction fetch stalls and the size of the hot code. |
| Split out rare branches of the same path and limit inlining there | 0 to 180 | 0 to 1 % | No gain assumed | Medium. Check delayed replies, failures and uploads. |
| Map code on 2 MiB pages | 0 to 90 | Under 0.5 % | No gain assumed | Medium. Requires a different link layout and host support. |
| Parse the numeric upstream once | Under 90 | Under 0.5 % | No gain assumed | Low. Check the error paths. |

Do not add the first two code estimates. They compete for
the same stalls. The candidate's text section is 1,087,387
bytes. Its executable segment has 4 KiB alignment. It
contains no full 2 MiB page. I would defer large pages until
a count shows that instruction address translation matters.
The earlier experiment with pages changed data only.

Start with a profile of successful and failed tunnels and
ordinary requests. Try the order alone first. Compare the
result with the same source, training mix and link options
apart from the order. If the machine does not fetch less
code or spend less time waiting for it, stop there. Check
the laptop tails and the small request rate before keeping
any change.

## Flow and the receive buffer

Flow at `c0d86fb8` on `compete/blood-ceiling-flow` starts
from the combined candidate at `29f36fb7`. Keep the limit
on the client side and leave the server socket to Linux.
This removes two flags, a time and the calls to change
the buffer hold. The paced measuring relay keeps the old
option. Rest and share remain separate.

Build from the Blood directory.

```sh
BLOOD_TOOLCHAIN=0.0.30 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/flow"
```

All six training loads contributed one profile each. The
compiler dropped no stale functions. Two further builds
matched byte for byte, including one after the last test
change. The paced measuring relay also built.

### Progress and memory

In a first control leave growth enabled in the existing
candidate. Twenty more runs of the isolated large reply
passed. Compare in three full S6 blocks at 30,000 small
requests/s with 64 slow readers. The lab discarded a block
for other CPU use and repeated it. In the retained blocks
the candidate peaked at 21.0 to 22.4 MiB and the control
at 73.1 to 74.1 MiB. The machine was too busy to compare
latency.

Now use the release build of Flow. In the unchanged full
`early` check it passed 19 of 20 times with one worker, 19
of 20 with two workers and four of four at the default
setting. Both timeouts were in the large reply part. These
checks shared the host with other tests.

In a further six matched runs on each build, alternate one
and two workers and sample queue sizes. Flow passed six,
closing Blood five and the candidate two. On the closing
timeout the server receive buffer had grown to 2.94 MB
and the proxy send queue to 2.61 MB. Both were full. In
a successful run on Flow the receive buffer grew to 6 MiB.
These comparisons favour Flow but do not establish that
a given answer always fits. A plain connection also timed
out in the [earlier control](#a-limit-in-the-live-checks).

Use the five-second S6 with 64 slow readers again. Run the
release twice under the lab limits. Then repeat in another
private network namespace with the original TCP limits of
the host. Keep the two blocks in order. All four blocks
were valid with 150,000 small requests each, no errors
and no missed arrivals.

| TCP receive / send maxima, MiB | Peak MiB | Process PSS MiB | p99 ms |
| --- | ---: | ---: | ---: |
| Lab 1 / 1 | 73.75, 73.40 | 3.76, 3.75 | .198, .470 |
| Host 6 / 4 | 135.31, 127.59 | 3.75, 3.76 | .242, 1.610 |

The lab lowers both socket maxima before a benchmark.
The first run with the host limits exceeded 128 MiB. The
process itself held about the same amount. The operating
system decides how much TCP can keep for each active
connection. Do not promise the lab peak on another host.
Two runs on shared cores cannot settle latency.

### Checks on Flow

The toolchain, format, lint and ordinary checks passed.
All 358 ordinary tests passed without cached verdicts and
the nine KDC tests passed separately. All 19 applicable
native checks with an implementation passed. FEAT-RULE-67
did not apply and P2 FEAT-AUTH-10 still has no native check.
Both worker counts passed 245 wire demands and 691 cases
each. FEAT-RULE-31 passed 50 more times with one worker,
all 450 cases. The trace judge accepted all 2,150 scenarios
on seeds 1, 2, 3, 17 and 42 with no known differences
allowed. All ten live checks passed in a separate run.
The two timeouts in the earlier repeats still count.

Repeat the eight [idle close pairs](#idle-closes-with-the-combined-worker)
at saturation. Of 4,000,000 requests on persistent client
connections per build, Flow gave 921 responses with status
502 and closing Blood 731. The servers recorded 70,993 and
69,613 idle closes. The numbers of requests they received
matched the 200s throughout. One pair gave 90 against 41.
The pooled ratio of 1.26 meets the limit of two.

Keep Flow as a separate scouting build. Race it against
the candidate on S6 and on transfers both ways, including
the network with delay. Check small request latency during
bulk work. Measure the peak and p99 with the lab limits.
The cost under the host limits and the remaining timeouts
need a decision before judgement. Leave the live check,
the application bound and the wire rule as they stand.

## Last loads of the night race

Eight blocks on the laptop. Rates compare with closing
Blood except where stated. Take the steady percentiles.

* Drop share. Against its own base it gave 0.465 of the
  download rate on S4 with an interval of 0.46 to 0.47.
  CPU per GiB rose to 2.16 times the original. Bulk fell
  to 0.83 with an interval of 0.80 to 0.91.
* Against blend2, gaps gave no separable difference in
  p50, p90, p99 or CPU on either light or middle load for
  requests or tunnels. The earlier counts of avoided empty
  polls did not establish a gain in service or CPU. Leave
  it out of the final build on this evidence. Keep it in
  the paired scouting builds to isolate admission.
* With 500 µs of delay the light request and tunnel p50
  and p99 on blend2 were 0.997 to 1.000 and CPU was 0.93
  to 0.94. The measured latency gains were local.
* At twice the load on S7, Goose served 1.18 times as many
  requests, blend2 1.20 and checks 1.24. Recovery held.
* Blend2 used 0.66 of the peak memory on S6 with an interval
  of 0.38 to 0.73. S3 download rate was 1.04 with an
  interval of 0.97 to 1.10. S4 download was 1.01 and
  bulk 1.00.

## Short local admission

Start with the candidate at `29f36fb7`. Keep every new
client on the accepting worker. With a shared listener
accept at most eight on a visit. Leave the listener ready
for the next worker or the next turn. With a sole worker
keep the limit of 64. Install the read watch and try the
first read on admission. Keep the checks on the place,
the queue and shutdown before each accept. The workers
can still move established busy tunnels.

Use `compete/blood-ceiling-short` and build from its Blood
directory. Train once on each of the six loads. The compiler
reported no stale functions. The second build matched.

```sh
BLOOD_TOOLCHAIN=0.0.30 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/short"
```

The question for the laptop is whether keeping the clients
local recovers the missing 5 % of two-core tunnel rate.
Check S1max and S7 on two cores too. A short batch lets
another worker take clients but does not guarantee a split.
Compare the tails and the spread after a burst. Keep the
candidate as the control.

Short at `9733c62a` passed 359 ordinary tests, nine KDC
tests and all 19 available native checks. Both worker counts
passed all 245 wire demands and 691 cases each. The release
binary still matched after extending the tests for both
workers. This is a scouting build.

### How a burst divides

Pause the proxy in a private network. Connect all the
clients, then resume both workers together. Count silent
clients, tunnels with CONNECT ready, and persistent HTTP
clients with a GET ready or sent 50 ms after resuming.
Wait for every status line and the end of each response
head before counting established connections.

Count the watches on each worker's epoll descriptor.
Subtract the listener and waker. Each silent client adds
one watch. Each established connection adds two. Require
the expected total, whole pairs on each worker and an
unchanged split after another 100 ms. Run 12 repeats per
build and size in each of two passes in opposite order.
This counts ownership after a burst. It does not measure
throughput.

Each row gives the smaller worker's share in clients on
Short and counts out of 24. A low count can depend on
how soon the second worker runs on this shared machine.

| Clients | Burst | Minimum | Median | Even splits | All on one |
| --- | ---: | ---: | ---: | ---: | ---: |
| Silent | 16 | 0 | 1 | 2 | 12 |
| Silent | 64 | 0 | 0 | 2 | 16 |
| Tunnels | 16 | 0 | 1 | 2 | 12 |
| Tunnels | 64 | 0 | 25 | 4 | 7 |
| HTTP ready | 16 | 0 | 4.5 | 2 | 8 |
| HTTP ready | 64 | 23 | 30 | 7 | 0 |
| HTTP after 50 ms | 16 | 2 | 6 | 6 | 0 |
| HTTP after 50 ms | 64 | 1 | 28.5 | 1 | 0 |

The candidate split all 192 bursts evenly. Short put all
clients on one worker in 55 of 192 bursts. One worker can
take a second batch before its peer wakes. The effect varied
between passes. For 16 tunnels the smaller share had a median
of seven in the first pass and was zero throughout the second.
Check the tails on the laptop before trading the even split
for a higher rate.

### The slow checks on Short

All ten process checks passed. FEAT-RULE-31 passed another
50 times on one worker, all 450 cases. On two workers the
trace judge accepted all 2,150 scenarios across seeds 1,
2, 3, 17 and 42 with no known differences allowed. The
uneven split after bursts still matters for the race.

## Holding the server buffer at a floor

Use the candidate at `29f36fb7`. Leave the client allowance,
the checks for progress, the deadlines and the release of
the hold alone. A slow reader still limits how far the proxy
reads ahead. The change is on the TCP socket from the proxy
to the server.

First set the receive lock. If the kernel refuses it, leave
growth to TCP as before. Otherwise read the buffer size. Only
if it is smaller than the floor, ask for half the floor with
SO_RCVBUF. Linux doubles the request. Clear the lock on
release so TCP can grow the buffer again. The paced measuring
relay still locks the original size.

The floor is a request, not a cap. A socket already above
the floor keeps its size. An earlier fast transfer can have
grown it as far as the host TCP maximum. The kernel can
limit the request to twice `net.core.rmem_max`. The explicit
request is independent of the TCP limit for automatic growth.
A host with a low limit may therefore give a different result.

### Choosing the size

Use the full unchanged `early` process check. Run each set
together in separate private networks. Alternate one and two
workers and vary the launch order. Sample TCP queues every
600 ms. Keep the host TCP limits. The initial probes use
the candidate's profile and the original six loads supply
a new one for the chosen size. Do not compare rates from
the probes.

Each entry counts timeouts. A dash means the build did not
run in that set. Every failure was in the large reply part,
including the check during shutdown.

| Build or requested floor | First 6 | Next 12 | Finer steps, 12 |
| --- | ---: | ---: | ---: |
| Closing Blood | 2 | 3 | 2 |
| Candidate | 3 | – | – |
| Flow | 0 | – | – |
| 144 KiB | 3 | 9 | – |
| 160 KiB | 3 | – | – |
| 192 KiB | 4 | – | – |
| 256 KiB | 3 | 7 | – |
| 272 KiB | – | – | 5 |
| 288 KiB | – | – | 0 |
| 304 KiB | – | – | 0 |
| 320 KiB | 0 | 1 | 0 |
| 416 KiB | 0 | 0 | – |

Choose 288 KiB. It was the smallest size tested that timed
out no more often than closing Blood in its matched runs.
This does not put an exact boundary on TCP growth. In one
failure at 256 KiB the receive buffer grew to 2.98 MB after
release. Both it and the proxy send queue were full.

### What the extra room costs

Use the release build. Run S6 with 64 slow readers at
32 KiB/s and 30,000 small requests/s for five seconds.
As for [Flow](#flow-and-the-receive-buffer), use a private
network with the lab limits, then a fresh one with the
host limits. Each retained block completed 150,000 small
requests with no errors or missed arrivals. Give the
two blocks in order.

| TCP receive / send maxima, MiB | Peak MiB | Process PSS MiB | Earlier Flow peak MiB |
| --- | ---: | ---: | ---: |
| Lab 1 / 1 | 28.34, 27.73 | 3.40, 3.40 | 73.75, 73.40 |
| Host 6 / 4 | 27.62, 26.97 | 3.36, 3.79 | 135.31, 127.59 |

The lab set aside eight host runs for other CPU use,
including repeats. Those peaks ranged from 26.81 to
37.45 MiB. Do not compare timing on this machine. The
candidate used about 21 MiB on the earlier lab runs.
For 64 sockets starting at 128 KiB, the requested increase
in their buffer limits totals 10 MiB. A limit does not
reserve that much memory.

### The release build of Held

Build `98dc0b0b` on `compete/blood-ceiling-held` in the
Blood directory.

```sh
BLOOD_TOOLCHAIN=0.0.30 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/held"
```

All six training loads contributed one profile each. There
were no stale functions. Two further builds matched byte
for byte, including one after restoring the paced relay
and extending the tests. The relay built too.

Repeat the unchanged full check in 20 matched pairs with
closing Blood. Run five pairs at a time, alternating one
and two workers within each group. Both builds passed 13
pairs. In six more, only closing Blood timed out. In one,
both timed out. Two of the seven closing timeouts were
during shutdown. Held's one timeout came before shutdown.
The receive buffer had grown to 1.89 MB. The send queue
held 2.61 MB. The check still depends on how far TCP grows
the buffer after release. Held meets the comparison here
but cannot promise that every reply will fit.

The socket test found 32 KiB instead of the requested
size before the change. It checks both a smaller buffer
and a larger one, then the release. The connected tests
also check the size during a hold and that more data gets
through after release. The application allowance is
unchanged.

The queue samples showed the 288 KiB setting in all 20
runs. With one worker Held passed ten and closing Blood
seven. With two workers Held passed nine and closing Blood
six. The profile, source and binary were the same for both
worker counts.

Held passed 360 ordinary tests without cached verdicts,
nine KDC tests and all 19 available native checks. As
before FEAT-RULE-67 did not apply and P2 FEAT-AUTH-10 has
no native check. The lab check, compiler checks and lint
passed. Each worker count passed 245 wire demands and 691
cases. The trace judge accepted all 860 scenarios on seeds
1 and 2, with no known differences allowed.
All ten live checks passed in a separate run. Keep the
earlier matched timeout in the record.

### Delayed transfers with a smaller MTU

Loopback normally uses much larger packets than Ethernet.
Set the MTU to 1,500 in a private network and use 500 µs
round trip delay. Run two S3 blocks on one core. All six
runs were valid with no errors or misses. Rates in GiB/s
are in block order.

| Build | Download | Upload |
| --- | ---: | ---: |
| Candidate | 4.30, 5.08 | 4.47, 4.18 |
| Held | 4.14, 4.66 | 4.39, 5.30 |
| Flow | 4.39, 4.34 | 4.33, 4.52 |

Held trailed the candidate on downloads in both blocks.
Two blocks on the shared machine cannot settle the cost.
Race all three on the laptop, including delayed downloads
and S6. Check whether Flow buys enough rate to pay for
the extra memory.

## One trial of tunnel function order

Take the candidate, its six-load profile and full LTO with
Blood 0.0.30 and clang 20. Use a private compiler driver to
ask lld 20 for a link map. The binary matched the candidate.
A list of every named function moved unnamed sections too.
Instead stop at the first such gap. The original order of
the first 443 symbols reproduced the candidate byte for
byte with the order option set.

Run one worker under Callgrind. After warming up, subtract
one second at 150 tunnels/s from four seconds at the same
rate. Use 64 clients and 64 bytes each way. Count only the
proxy executable. Pick functions with at least half an
instruction per tunnel in that difference. Of the 140
frequent addresses, 130 were in the first group. They
accounted for 99.4 % of instructions in the executable.

Move these to the front of the list. Keep the relative
order within each part. Leave every other symbol in its
old order. Both links warned about references to undefined
symbols during LTO. Check the final maps. All 443 names
landed in the requested order. All 1,983 named symbols in
the text section kept their sizes. The rest of the text
moved by 192 bytes.

Model a 32 KiB instruction cache with eight ways and
64-byte lines. Count lines and pages reached by at least
half an instruction per completion. Repeat for requests
at 400/s with a 1 KiB body. All runs completed the offered
load without errors.

| Load and order | Instructions | Instruction misses | Lines | 4 KiB pages |
| --- | ---: | ---: | ---: | ---: |
| S2 original | 35,847 | 1,469 | 1,302 | 59 |
| S2 tunnels first | 35,195 | 1,448 | 1,297 | 51 |
| S1 original | 4,412 | 0.73 | 211 | 18 |
| S1 tunnels first | 3,880 | 3.25 | 218 | 22 |

The model reached fewer pages on tunnels. The drop in
misses was smaller than the change in instructions. The
number of turns in the loop can vary under tracing.

Count S2 at saturation on one core. Discard a first set
of eight pairs. Asking for six hardware counters together
gave implausible readings, including three instructions
for an entire run. Repeat with four events in eight pairs,
reversing the order each time. All 597,759 tunnels finished
without errors. Divide each count by the completions in
that run. The ratio is the median of the eight trial to
control ratios.

| Per tunnel | Original median | Tunnels first median | Ratio | Lower in pairs |
| --- | ---: | ---: | ---: | ---: |
| Program instructions | 55,247 | 55,207 | .999 | 5 |
| Program cycles waiting for code | 8,196 | 8,604 | 1.013 | 4 |
| Program cycles | 24,349 | 24,876 | 1.013 | 3 |
| Kernel cycles | 193,333 | 216,363 | 1.116 | 2 |
| Total cycles | 217,745 | 241,605 | 1.103 | 2 |

Stop here. The modelled misses fell by 1.4 %, short of
the 5 % chosen for this trial. The machine spent less
time waiting for code in only four pairs. Total cycle
ratios ranged from .88 to 1.32. The shared cores cannot
put a price on the change. There is no case for carrying
a build-specific order file to the laptop.

## Cache, four changes on the candidate

Start at `29f36fb7`. Keep the admission rule and receive
buffer of that build. Short and Held remain separate.
Keep quick ACK off on the upstream dial. Draw the random
bytes as before.

1. `7bbe1327` uses `recv` with zero flags on sockets in
   the repeated HTTP path and the plain tunnel relay.
   A pipe still needs `read`.
2. `96cc0a77` and `e4bab41b` can leave the three upstream
   probe settings until the first setup wake.
3. `b959935d` looks one event ahead in the batch returned
   by the poller. If the index fits the table, ask for
   the row and its stored bytes. Only the ordinary event
   handler may act on the row. The Blood declarations
   name the LLVM prefetch intrinsic. The release build
   emits two prefetch instructions at offsets 0 and 158
   within a 704-byte row. We do not read the row to find
   which head will be wanted.
4. `5fe7d55e` lends an empty buffer when the new server
   connection is ready. Lending it before the dial could
   lose it when replacing the previous connection. Write
   the token and the tunnel log timestamp straight into
   the output between the fixed pieces. This removes two
   temporary strings. Keep the existing limit on spares.
   The earlier trial of function order gave no reason to
   carry a separate link order.

### The first probe

For plain upstream CONNECT with a setup deadline and a
probe period of ten seconds or more, bring the first setup
wake forward to at most two seconds. If an earlier wake
is already queued, use it. If a later one is queued, set
the options at once. The limit itself stays where it was.
The wake survives agreement, even with no idle limit.
Check the socket on a wake or before moving the tunnel to
another worker. The new worker cannot inherit the old
worker's heap entry. A cut drains for at most five seconds.

A long tunnel pays for a check of the option and may wake
earlier. A short one can finish without any of the three
calls. With no setup deadline, a short probe period, TLS,
a direct target or ordinary HTTP, keep the old timing.
The client side still inherits the listener settings.

### Each change alone

Build each separately on the same candidate with full LTO.
The receive change used the candidate profile with no stale
functions. Train each other build on the six loads.
Use one worker on one shared core. Alternate the order in
eight pairs of two seconds at saturation. S2 has 64 clients
and 64 bytes each way. S1 has 512 connections and 1 KiB
replies. Count cycles and instructions in the proxy, in
the kernel and in the program. Divide by completions.
Each ratio is the median of the eight ratios to the
candidate. The last column counts pairs with fewer total
instructions.

| Load and change | Completions | Program instructions | Kernel instructions | Total instructions | Total cycles | Lower |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| S2 recv | 540,896 | 1.000 | .995 | .996 | .836 | 7 |
| S1 recv | 2,782,754 | 1.011 | .983 | .985 | 1.079 | 8 |
| S2 probes after dial | 581,377 | 1.003 | .982 | .986 | 1.033 | 8 |
| S2 probes at first setup wake | 525,042 | .996 | .979 | .983 | .942 | 8 |
| S1 prefetch | 2,872,393 | 1.004 | .997 | .997 | 1.047 | 4 |
| S2 buffers and strings | 590,612 | .965 | 1.000 | .993 | .983 | 8 |

No errors or missed arrivals. Each tunnel log accounted for
all the bytes in both directions. The median instructions
per tunnel with the revised probe change came to 250,407
against 254,374. Total cycles fell in five pairs and the
ratios ranged from .86 to 1.11. The buffers and strings
came to 251,948 instructions against 253,756. The medians
for the receive change at 512 connections were 35,365
against 36,200 per request.

On the shared cores the total cycle ratios for prefetch
ranged from .59 to 1.73. Program cycles fell in six pairs,
total cycles in four. The stored request starts at the
prefetched address. The reply starts further along. The next event
still has to read the direction from the middle line.
Judge this one at 512 connections on the laptop. Do not
add the gains or infer speed from the counts.

Trace 600 tunnels at 600/s. The receive change moved 1,200
calls from read to recvfrom. At 15,000 requests/s on 512
connections, reads fell from 29,217 to 144. The call
counts include the warm-up.

### A dial that takes another turn

The first version chose the wake when the dial finished.
By then a token request or a dial could already have put
a much later wake on the heap. Choose when putting the
first setup deadline on the heap instead. The deadline
can only move earlier while queued. No extra entry is
needed for the probes.

Trace 600 short tunnels per run. Add 1 ms each way on
the upstream port alone. Count all setsockopt calls.
The last column uses the revised source with the old
profile for this call count only. All runs completed
without errors or missed arrivals.

| Workers | Extra round trip | Candidate | Choose after dial | Choose at first wake |
| --- | ---: | ---: | ---: | ---: |
| 1 | None | 3,000 | 1,212 | 1,200 |
| 1 | 2 ms | 3,000 | 2,994 | 1,200 |
| 2 | None | 3,000 | 2,997 | 2,694 |
| 2 | 2 ms | 3,000 | 3,000 | 2,739 |

With two workers the accepting worker often sets a read
deadline before reading the head. Leave it alone and set
the probes at once. The fraction saved depends on when
the first bytes arrive.

Leave one tunnel silent with the idle limit disabled.
The upstream side used one getsockopt and three setsockopt
calls. At 2.4 s both TCP timers had about 27 s left.
Both peers counted one more incoming segment between
29.3 and 31.8 s. The test for a sleeping worker failed
when we removed the check at the wake. The test for a
handover failed when we removed the check at the move.

### The release build of Cache

Build `2151e5739a6a2807eac3bf5b8bcefc76c21a8f59` from
`compete/blood-ceiling-cache`. In `ports/blood` run

```sh
BLOOD_TOOLCHAIN=0.0.30 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/cache"
```

All six training loads wrote counts. The build had no
stale functions. A second build from the checked-in
profile gave the same bytes. Check, lint and the lab
checks passed. All 362 ordinary tests ran without cached
verdicts. They and the nine KDC tests passed. All 19
available native checks passed. FEAT-RULE-67 did not
apply and P2 FEAT-AUTH-10 still has no native check.

Both one and two workers passed 245 wire demands covering
691 cases each. The trace judge accepted all 860 scenarios
on seeds 1 and 2, with no known differences allowed.

The release and the earlier build that chose the wake
after the dial each passed nine of ten live checks.
Both timed out on the large reply in `early` before
shutdown. Cache keeps the candidate's receive buffer.
Use it for scouting only. Held is the separate trial
of a floor for that buffer.

Race Cache against the candidate with one and two
workers. Measure short tunnels and requests at 512
connections first. Include 16 connections and delayed
tunnels to check the cost away from the busiest cases.
Check bulk in both directions. Count the program and
kernel cycles together on the same loads.

## The combined worker for judging

### What the laptop settled on 2 January

Eight blocks. The candidate reached 1.10 times closing
Blood's rate for requests and 1.36 for tunnels on one
core. Its median latencies at the middle rates were
0.75 and 0.80 of closing Blood's. The corresponding
p99 ratios were 0.82 and 0.90.

Rest used 0.83 of the candidate's CPU on light tunnels
on one core, with the same median and p99. On two cores
at the middle rate it used 0.91, with a median of 0.94.
Keep Rest. Drop the second wait score. Keep recv, the
later probes and the spare buffers from Cache. Leave
out prefetch pending a gain of its own.

Flow took four times the candidate's peak memory on S6.
It bought no gain in either download rate without delay.
Short's two-core tunnel rate was 1.02 of the candidate's
with an interval of 0.98 to 1.10. That cannot pay for
leaving a burst of long connections on one worker.

### Sharing a burst with a quiet worker

Use the existing notice for tunnel handover. Take at most
eight and read straight away if the next worker has mail
on its way or was marked busy in the last 30 ms. Otherwise
offer it half as the candidate did. The notice estimates
activity. The peer may have fallen asleep since the sample.

Repeat [the burst check](#how-a-burst-divides) on the
release builds in both orders. Each cell gives the number
of even splits out of 24. Neither build put a whole burst
on one worker. The one uneven split was 29 and 35.

| Clients | Candidate at 16 | Combined at 16 | Candidate at 64 | Combined at 64 |
| --- | ---: | ---: | ---: | ---: |
| Silent | 24 | 24 | 24 | 24 |
| Tunnels | 24 | 24 | 23 | 24 |
| HTTP ready | 24 | 24 | 24 | 24 |
| HTTP after 50 ms | 24 | 24 | 24 | 24 |

### Why a delayed HTTP download slowed down

On the laptop use one core and 500 µs round trip delay.
Each cell is the median of eight ratios to closing Blood
in the same block. Tunnels held their rate. The change
in plain HTTP began with Blend.

| Worker | S3 down rate | CPU per GiB |
| --- | ---: | ---: |
| Greedy | 1.00 | 1.00 |
| Wave | 1.00 | 0.99 |
| Spring | 1.00 | 0.99 |
| Blend | 0.94 | 1.18 |
| Blend2 | 0.90 | 1.23 |
| Candidate | 0.94 | 1.18 |
| Held | 0.84 | 1.32 |

Count in the worker in private builds with full LTO and
no profile. Set the MTU to 1,500 in a private network
and add 250 µs each way. Use one worker and 16 persistent
connections. Each asks for 1 MiB at a time for two seconds
after one warm-up apiece. Include the warm-ups in the byte
and call counts. Check the upstream bytes against completed
answers. Reverse the order on alternate runs. The tables
give medians over four blocks on the shared VPS.

First compare the closing code on Blood 0.0.30 at
`09a36028`, the candidate at `29f36fb7` and the change to
pacing at `580347fc`. This last build includes Rest and
Held, with one score. The receive and splice sizes are
means in KiB from the upstream socket. The counts are
per MiB. A queue check asks how many client bytes still
lack an acknowledgement.

| Worker | Receive KiB | Splice KiB | Receives | Splices | Queue checks | CPU µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Closing | 17.1 | 306 | 1.05 | 3.28 | 0 | 215 |
| Candidate | 16.2 | 174 | 1.02 | 5.85 | 6.26 | 236 |
| Revised pacing | 16.7 | 309 | 1.04 | 3.26 | 0.02 | 213 |

The extra calls were mostly splices of at least 64 KiB.
The count in that group went from 2.54 to 5.30 and back
to 2.54. Below 16 KiB it stayed under 0.03. The ordinary
receive usually took the head and the start of the body.

| Worker | Ordinary waits | Zero-time polls | Empty | Ready at once | Ready later | Active µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Closing | 1.00 | 0 | 0 | 0 | 0 | 0 |
| Candidate | 0.18 | 8.03 | 7.21 | 0.85 | 0.02 | 0.78 |
| Revised pacing | 0.20 | 23.85 | 23.06 | 0.72 | 0.08 | 2.54 |

An ordinary wait may return at once. The worker first
tries a zero-time poll when the score allows it. A ready
event ends the search. After a miss it checks the clock
between polls for up to 60 µs, stopping sooner for a
timer or a long gap. The active column sums these spans.
It excludes immediate hits and long interruptions. CPU
above is the sum of scheduled time over the proxy threads.
The extra polls after the pacing change cost less here
than repeatedly using a small pipe allowance.

### Switch off one change at a time

Repeat with counters for both directions of the pipe,
the receive buffer and entry to the compact row. Start
each experiment from the candidate. In the pipe trial
go back to needing a full ordinary read before the first
splice. Take blocked bytes back from the pipe as before
Blend. In the trial without the hold omit the socket
options but still pace the answer. In the trial without
pacing use the ordinary 512 KiB limit throughout. The
last two rows are the separate Held and combined builds.

| Worker | Receive KiB | Splice KiB | Splices per MiB | Ordinary waits per MiB | Empty polls per MiB | Holds per GiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Candidate | 16.1 | 164 | 6.14 | 0.15 | 5.31 | 470 |
| No active wait | 16.3 | 131 | 7.68 | 1.42 | 0 | 583 |
| Old pipe rule | 16.9 | 148 | 7.00 | 0.12 | 11.28 | 507 |
| No compact row | 16.2 | 110 | 9.25 | 0.11 | 6.06 | 788 |
| No socket hold | 16.4 | 141 | 7.26 | 0.10 | 9.55 | 0 |
| No pacing | 17.3 | 287 | 3.51 | 0.39 | 35.93 | 0 |
| Held | 16.2 | 136 | 7.43 | 0.09 | 5.50 | 600 |
| Combined | 16.8 | 309 | 3.26 | 0.17 | 25.18 | 3.6 |

Count calls to set the hold. Each had a matching release.
With the socket calls omitted there were still 526
attempts per GiB. A separate system call trace of Held
found just 16 requests to raise the buffer, one per
connection. Subsequent holds can find it large enough.

The compact row had zero entries even when enabled.
A 1 MiB answer cannot fit it. The variation in that
control shows how sensitive the count is to the time
at which the worker processes an event. Neither sleeping
nor going back to the old pipe rule restored the larger
transfers. Removing pacing did. The combined build keeps
pacing and makes the extra work rare.

On the way out, count successful pipe drains and ordinary
writes per flush. A flush can make several send calls.
The candidate moved 163 KiB per drain and 16.2 KiB per
ordinary write. Held moved 135 and 16.3. The combined
build moved 309 and 17.1. Queue checks per MiB were
7.17, 10.08 and 0.025 respectively.

### What happens at the end of the answer

In another four blocks, count the allowance at the end
of each answer and how often the last step had already
gone to TCP. The latter counts only steps still short
of the full allowance. TCP taking the bytes does not
mean that the client has acknowledged them.

| Worker | End at 512 KiB | Below 512 KiB with enough sent for the next step | Holds per GiB | Splices per MiB |
| --- | ---: | ---: | ---: | ---: |
| Candidate | 29.0 % | 58.6 % | 730 | 8.36 |
| Held | 58.8 % | 33.6 % | 425 | 6.34 |
| Combined | 99.9 % | 0.1 % | 3.1 | 3.42 |
| Combined without active wait | 99.8 % | 0.2 % | 3.5 | 3.20 |
| Combined without the buffer floor | 99.8 % | 0.1 % | 2.6 | 3.22 |

This time Held and the candidate changed places. The VPS
shows repeated holds on a fast connection in both builds.
It does not pin the extra laptop loss on the larger buffer
or on cache misses. The number of resets varies with the
timing of reads, writes and acknowledgements. In a separate
control, turn off all download pipes on the candidate. A
copy took 60 KiB on average. It took 17 receives per MiB
and 379 µs of CPU against 243 µs for the candidate.

The candidate forgets an unfinished step at each answer.
Until one answer reaches 512 KiB, the next starts again
at 64 KiB. That can mean another hold even though the
client soon acknowledges all the bytes. Keep the size,
byte mark and time of the unfinished step. At the first
queue check for the next large answer on that connection,
finish the step if enough bytes were acknowledged within
100 ms. Otherwise start again at 64 KiB. Keep the same
growth test, slow reader limit and escape for uploads.
The combined build made 29 to 32 holds in a whole run
of 8,782 to 12,221 answers on 16 connections.

### Release build

Use `compete/blood-ceiling-final`. In `ports/blood` run

```sh
BLOOD_TOOLCHAIN=0.0.30 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/final"
```

All six training loads wrote counts. The build had zero
stale functions. A rebuild with the checked-in profile
matched byte for byte. Compiler checks, lint and the lab
checks passed. All 363 ordinary tests ran without cached
verdicts. They and the nine KDC tests passed. All 19
available native checks passed. FEAT-RULE-67 did not
apply and P2 FEAT-AUTH-10 still has no native check.

Both one and two workers passed 245 wire demands covering
691 cases each. FEAT-RULE-31 passed 50 more times with
one worker, covering 450 cases.
The trace judge accepted all 860 scenarios on seeds 1
and 2 with no known differences allowed.
All ten live checks passed in a separate run, including
`early`.

Run the full unchanged `early` check in 20 matched pairs
under the host buffer limits. Each pair ran in separate
private networks. Run five pairs at once and alternate
worker counts. Check the socket queues every 600 ms.

| Workers | Closing passed | Combined passed |
| --- | ---: | ---: |
| 1 | 7 of 10 | 9 of 10 |
| 2 | 8 of 10 | 10 of 10 |

Fourteen pairs passed on both. Only closing timed out in
five, once during shutdown. Only the combined build timed
out in one, before shutdown. All 20 combined runs showed
the 288 KiB floor. In the timeout the receive buffer had
grown to 2.98 MB and the send queue held 2.62 MB. Raising
the floor helps TCP resume growth. It cannot guarantee
every answer will fit.

On the shared VPS run four full S3 blocks with one worker
and 500 µs round trip delay. The lab discarded a further
block for CPU load. All counted runs were valid with no
errors or missed arrivals. These are medians of ratios
to closing Blood in the same block.

| Build | Down rate | Down CPU per GiB | Up rate | Up CPU per GiB |
| --- | ---: | ---: | ---: | ---: |
| Candidate | 0.906 | 1.129 | 1.006 | 1.018 |
| Combined | 0.966 | 1.053 | 1.057 | 0.959 |

The combined download rate ranged from 0.776 to 1.013 of
closing Blood. The VPS cannot settle the remaining gap.

Use the same S6 check as for Held. Each of four blocks
completed 150,000 small requests with no errors or misses.
With the lab TCP limits the peaks were 26.63 and 28.31 MiB.
With the host limits they were 29.38 and 26.92 MiB. Process
PSS stayed between 3.78 and 3.83 MiB.

| Change to judge | Evidence so far | Risk |
| --- | --- | --- |
| Finish a recent step across answers | Splices per MiB back near closing Blood | Medium. Check the first slow answer after a quick one |
| Keep the 288 KiB floor with that step | Fewer timeouts than closing Blood in the matched pairs | Medium. Delayed downloads still need the laptop comparison |
| Offer half to a quiet peer | 192 even splits in 192 bursts | Medium. The activity sample can be old |
| Rest with one score | Lower CPU for light tunnels in the separate Rest trial | Low. Check the first request after a pause |
| Socket reads, later probes and spare writes | Fewer instructions in the separate trials | Low. Check delayed tunnels and a light load on two workers |

Race the combined worker against closing Blood first at
S3 down with 500 µs round trip delay. Does it recover
both rate and CPU per GiB with the floor in place? Check
S6 and the two-core spread as well as the usual rates
and tails before choosing the final set.
