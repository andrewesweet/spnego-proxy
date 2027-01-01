# How fast can Blood serve a request?

[Latest comparisons](#1-january-2027-second-set-of-experiments) · [Latency](#what-the-proxy-adds) · [Saturation](#saturation) · [Rival designs](#designs-for-the-next-comparison-in-order)

## 1 January 2027, first measurements

The revised [brief](../../docs/plans/port-comparison/blood-ceiling.md) puts throughput, latency and variation first.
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
