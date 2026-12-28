# Results of round two

All three proxies gained on every metric that they had named before the race, so all three go on to
[round three](round-three.md). The race ran on the laptop on 28 December 2026: 12 paired blocks, end of round
two (`919381f`) against its start (Go `2c84a63`, Rust `2701969`, Blood `3df07db`), under the rules in
[optimise.md](optimise.md). Of 1,038 rows, 30 were discarded because
something else ran on the machine, and their blocks were repeated. One row was invalid.

## Gains, one core

Ratios are new over old with the 95 % interval. Every Holm-corrected p is below 0.02.

| Metric | Go | Rust | Blood |
| --- | --- | --- | --- |
| S1max, requests/s | 1.169 [1.152, 1.183] | 1.158 [1.147, 1.169] | 1.126 [1.113, 1.133] |
| S1, CPU for each request | 0.780 [0.766, 0.826] | not named: 0.961 | not named: 0.917 |
| S2, CPU for each tunnel | 0.909 [0.843, 0.964] | 0.852 [0.778, 0.921] | 0.875 [0.789, 1.000] |
| S3, CPU, download | not named: 0.958 | 0.776 [0.761, 0.822] | 0.661 [0.656, 0.705] |
| S3, CPU, upload | not named: 0.997 | 0.767 [0.753, 0.782] | 0.688 [0.670, 0.732] |
| S4, CPU | 0.920 [0.896, 0.939] | 0.712 [0.686, 0.734] | 0.734 [0.721, 0.772] |
| S5, memory with 1,600 tunnels | 0.348 [0.343, 0.353] | 0.617 [0.614, 0.621] | 0.864 [0.858, 0.872] |
| S8, start-up | not named: 1.007 | 0.640 [0.635, 0.642] | not named: 0.999 |

Unplanned gains with two cores: S1 CPU of Go 0.668, S2 CPU of Rust 0.692 and of Blood 0.804, S4 CPU of Rust
0.778 and of Blood 0.764.

## Harm

No loss at the limits of the rules, with one open point: Blood's S2 p99 on one core, 0.981 [0.564, 1.740],
stays too noisy to judge after 24 blocks. Nine p99 intervals of the first session were too wide or incomplete, so S1 and
S2 ran for 12 more blocks in all three profiles. The other p99 times are now settled. Rust's S1 with the
LAN delay looked worse at first, 1.121, and is 1.036 [1.006, 1.158] over 24 blocks, inside the limit of 25 %.

Not measured: S2 with the LAN delay for Rust and Blood, because single tunnels failed in the blocks 0 and 11 of
two sessions. Three resets of Blood in 260,000 tunnels had looked like a fault of the proxy. The Blood thread
found the cause in the kernel: with the delay, the last ACK of a handshake and the first data arrive together, two CPUs
handle them at the same time, and the kernel answers with a reset. A plain listener without any proxy had
12 in 917,543 connections. The failures of the older versions, one 502 each, fit the same race on the
way to the upstream.
S4 throughput on two cores is not reported, because the load generator reached its limit.

## Standings after round two

Medians, end of round two. Bold is the best where the paired interval against both others excludes 1.

| Metric | Go | Rust | Blood |
| --- | ---: | ---: | ---: |
| S1max, requests/s | 121,200 | 119,600 | **143,300** |
| S1, CPU ms for 1,000 requests, one core | 43.6 | 44.4 | 41.6 |
| the same, two cores | 47.6 | 49.6 | **44.9** |
| the same, one core, LAN delay | 22.6 | 24.8 | **20.9** |
| S2, CPU ms for each tunnel, one core | 0.279 | 0.190 | 0.203 |
| the same, two cores | 0.406 | **0.210** | 0.218 |
| S2, median time to open a tunnel in ms, two cores | 0.549 | **0.422** | 0.438 |
| S3, CPU ms for each GiB, download | 91.7 | 100.5 | 93.5 |
| S3, CPU ms for each GiB, upload | 96.3 | 101.9 | 96.8 |
| S4, CPU ms for each GiB, one core | **79.0** | 84.1 | 85.9 |
| the same, two cores | 108.7 | 109.3 | **81.9** |
| S4, GiB/s, one core | **12.4** | 11.7 | 11.4 |
| S5, MiB with 1,600 tunnels | 10.6 | 7.2 | **3.9** |
| S7, share of the best throughput kept at twice the load | 0.961 | 0.975 | 0.909 |
| S8, start-up in ms | **18.5** | 19.3 | 19.1 |

At twice the load Blood still answers more requests than the others, 76,600 a second against 59,800 and 61,300.
It loses more of its own best throughput. Round three showed that the load generator limited these figures of S7;
[its results](results-round-three.md) replace them. No p99 time separates the three proxies on one core.
The table holds the first 12 blocks. The S1 and S2 medians over 24 blocks differ from it by 8 % at most and change no
order.

## Limits

One laptop, one session for each profile, and a load generator on the same machine. The proxies are three
programs by three threads; the figures do not separate a language from its implementation.
The final race repeats all of this with 24 blocks and workloads that no thread has seen.
