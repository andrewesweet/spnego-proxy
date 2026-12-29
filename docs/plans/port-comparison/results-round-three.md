# Results of round three

Every metric that a proxy had named before the race got better by 5 % or more, so all three go on to
[round four](round-four.md). The race ran on the laptop on 28 December 2026 under the rules in
[optimise.md](optimise.md): 12 paired blocks, end of round three (`f8fcf88`) against its start (Go `919381f`,
Rust `60e7255`, Blood `e41566c`). S7 ran in a session of its own with a repaired load generator (`e37c17d`).
Twelve more blocks of S1 and S6 followed for three p99 intervals that were too wide.
Of 1,314 rows, 90 were discarded because something else ran on the machine, and were repeated. No row was invalid.

## Gains on the named metrics

Ratios are new over old with the 95 % interval. The Holm-corrected p is 0.034 for Blood's S4 on two cores and
below 0.01 for all others.

| Port | Metric | Ratio | Old | New |
| --- | --- | --- | ---: | ---: |
| Go | S2, CPU ms for each tunnel, one core | 0.679 [0.633, 0.705] | 0.250 | 0.169 |
| Go | the same, two cores | 0.458 [0.456, 0.469] | 0.388 | 0.177 |
| Go | S5, MiB with 1,600 tunnels | 0.477 [0.474, 0.490] | 10.8 | 5.2 |
| Rust | S1max, requests/s | 1.141 [1.123, 1.151] | 117,700 | 133,700 |
| Rust | S3, CPU ms for each GiB, download | 0.901 [0.885, 0.944] | 97.3 | 89.0 |
| Rust | S5, MiB with 1,600 tunnels | 0.657 [0.654, 0.671] | 7.2 | 4.8 |
| Blood | S2, CPU ms for each tunnel, one core | 0.921 [0.910, 0.947] | 0.181 | 0.167 |
| Blood | the same, two cores | 0.885 [0.844, 0.932] | 0.201 | 0.177 |
| Blood | S4, CPU ms for each GiB, one core | 0.948 [0.923, 0.958] | 81.8 | 76.1 |
| Blood | the same, two cores | 0.934 [0.831, 0.961] | 83.0 | 77.3 |

Gains that nobody had named, with the LAN delay: S2 CPU of Go 0.555, of Rust 0.906 and of Blood 0.877, and S1 CPU of Rust
0.862. On one core Rust's S2 CPU fell to 0.925 and its S4 CPU to 0.930. Go opens a tunnel on two cores in 0.41 ms
instead of 0.57.

## Harm

Rust and Blood stay within the limits of the rules in all 30 metrics judged. Go does so in 28. Its p99 in S1 may
have become worse, and 24 blocks do not settle it. The limit is 1.25.

| Port | Metric | 12 blocks | 24 blocks | |
| --- | --- | --- | --- | --- |
| Go | S1 p99, one core | 1.042 [0.923, 1.171] | 1.070 [1.013, 1.350] | possible loss |
| Go | S1 p99, two cores | 0.962 [0.697, 1.474] | 1.038 [0.861, 1.319] | possible loss |
| Rust | S6 p99 | 0.997 [0.904, 1.426] | 1.026 [0.942, 1.140] | within the limit |
| Blood | S1 p99, one core | 1.050 [0.875, 1.293] | 1.047 [0.897, 1.172] | within the limit |

The loss on one core did not come back in a separate session of 24 blocks: 1.003 [0.891, 1.032]. That session also raced five
builds, each without one step of the round, and none was faster. One of them runs the same code as round three on one core and still
came out at 1.067 [0.970, 1.281], which shows the noise of this metric. No change was taken back. Two cores
were not repeated.

The 12 extra blocks used the same lab program and the same proxies as the first session, checked by SHA-256. The checkout
beside them was a newer one (`e37c17d`), and the lab writes that name into its rows. It was set to `f8fcf88` in a copy, because the report
joins only sessions of one revision.

One tunnel of 1.5 million failed, in Blood's old program with the LAN delay. The packet record shows a reset by the
kernel, the fault described in [the ideas of round two](ideas-round-two.md).

Not measured: S4 throughput on two cores, because the load generator reached its limit.

## Overload

The figures of S7 in round two were limited by the load generator, and so is the order that they gave. The
generator started a goroutine and a timer for every waiting request. At twice the load it used 73 to 81 % of its CPUs on this
laptop, and one row of Blood showed 30 % of its best throughput while the proxy was idle. Version 3 of S7 keeps one queue.
The generator now uses at most 62 % in any step (median of the rows), and in every row the proxy uses its whole core at twice the load.

| At twice the load, 512 connections, one core | Go | Rust | Blood |
| --- | ---: | ---: | ---: |
| Requests answered per second | 63,200 | 67,300 | **91,400** |
| Share of the best throughput kept | 0.99 | 0.97 | 0.99 |

All three keep their throughput under overload, and answer as before within 0.2 s after it.
Blood answered the most in each of the 12 blocks.

## Standings after round three

Medians of the first 12 blocks. Bold is the best where the paired interval against both others excludes 1.

| Metric | Go | Rust | Blood |
| --- | ---: | ---: | ---: |
| S1max, requests/s | 120,000 | 133,700 | **148,100** |
| S1, CPU ms for 1,000 requests, one core | 42.7 | 41.3 | 40.9 |
| the same, two cores | 46.6 | 47.0 | **44.2** |
| the same, one core, LAN delay | 23.2 | 21.1 | **19.6** |
| S2, CPU ms for each tunnel, one core | 0.169 | 0.171 | 0.167 |
| the same, two cores | 0.177 | 0.189 | 0.177 |
| the same, one core, LAN delay | 0.131 | 0.125 | **0.118** |
| S2, median time to open a tunnel in ms, two cores | **0.408** | 0.425 | 0.417 |
| S3, CPU ms for each GiB, download | 88.2 | 89.0 | 86.0 |
| S3, CPU ms for each GiB, upload | 92.4 | 98.4 | 89.2 |
| S4, CPU ms for each GiB, one core | 77.0 | 76.8 | 76.1 |
| the same, two cores, see below | 108.2 | 111.5 | 77.3 |
| S4, GiB/s, one core | 12.7 | 12.8 | 12.9 |
| S5, MiB with 1,600 tunnels, memory of the process | 5.2 | 4.8 | **3.6** |
| S5, MiB with 1,600 tunnels, control group with kernel memory | 8.9 | **7.4** | 7.9 |
| S8, start-up in ms | **18.5** | 19.6 | 19.2 |

On one core the three are now level for opening tunnels and for bulk data in tunnels. Blood leads where many small requests
arrive.

**S4 on two cores is a trade and no lead.** Blood uses one of the two cores there, and Go and Rust use both. For the same
bytes Blood needed a median of 4.8 s, Go 3.7 s and Rust 3.8 s. So Blood spends less CPU and takes longer. The generator
was near its limit for Go and Rust, so their true time may be shorter still.

**The memory of the process flatters Go.** One of its steps gives up the pages of the program file after a burst. They stay in
the page cache of the machine, so that frees nothing. The control group shows what the machine really gives: Go 0.898
[0.885, 0.914] against round two, Rust 0.763 [0.756, 0.768], Blood 1.000. From round four on, S5 is judged by the control group.

S5 reads the memory after 1 s without a byte. Rust's tunnels rest after 500 ms, so a tunnel that is quiet for a
shorter time needs more than the table shows. The echo through 1,600 tunnels at once took Rust a median of 27 ms instead of
20, because each tunnel had to wake up; Go took 17 and Blood 19. The rules do not judge that figure.

## What Blood's new compiler changed

Blood moved from 0.0.23 with clang 19 to 0.0.25 with clang 20 before its first idea. The old program built with the
new compiler is its reference above, so none of this counts as a gain of the round. Old compiler over new, from a
filter race of six blocks: S2 CPU on two cores 1.081 [1.056, 1.127], S1 CPU 1.044 [1.006, 1.096]. Memory in S5 fell by
about 4 %.

## Limits

One laptop with Linux, and a load generator on the same machine. Most gains come from the way the proxies use Linux
system calls, so these figures say nothing about macOS. The proxies are three programs by three threads; the figures do
not separate a language from its implementation. The final race uses 24 blocks and workloads that no thread has seen.
