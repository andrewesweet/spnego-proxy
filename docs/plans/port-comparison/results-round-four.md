# Results of round four

Each proxy improved the one metric that it had named. The race ran on the laptop on 29 December 2026 under the rules in
[optimise.md](optimise.md) and [round-four.md](round-four.md): 12 paired blocks, end of round four (Go `9746f0c`, Rust `a3891bd`,
Blood `0f6d80f`) against round three. Twelve more blocks of S1, S2 and S6 followed for intervals that were too wide.
Of 1,422 rows, 54 were discarded because something else ran on the machine, and were repeated. No row was invalid.

## Gains on the named metrics

Ratios are new over old with the 95 % interval. The p of the signed-rank test is 0.0015 for Blood and 0.0005 for the other two.

| Port | Metric | Ratio | Old | New |
| --- | --- | --- | ---: | ---: |
| Go | S1max, requests/s | 1.298 [1.279, 1.313] | 121,200 | 156,700 |
| Rust | S3, CPU ms for each GiB, upload | 0.929 [0.916, 0.952] | 97.6 | 91.2 |
| Blood | S4, seconds for the same bytes, two cores | 0.740 [0.736, 0.876] | 4.88 | 3.61 |

- **Go** now serves plain requests in its event loop, without a goroutine for each client. The same step raised its S7
  at twice the load from 63,300 to 90,800 requests/s. Nobody had named that figure.
- **Blood** pays for its gain. Its S4 now uses both cores and spends 0.104 CPU seconds for each GiB instead of 0.078.
- **The rule for S4 on two cores is younger than Blood's first result.** [round-four.md](round-four.md) says so and gives the reasons.

Gains that nobody had named, with the LAN delay: S1 CPU of Go 0.942 [0.892, 0.959] and S1 p99 of Blood 0.854 [0.702, 0.997].

## Harm

Blood stays within the limits in all 28 metrics judged, Go in 27 and Rust in 26. Three p99 intervals still reach the
limit of 1.25 after 24 blocks, and the rules allow no more.

| Port | Metric | 12 blocks | 24 blocks |
| --- | --- | --- | --- |
| Go | S6 p99, one core | 1.008 [0.889, 1.372] | 1.045 [1.008, 1.827] |
| Rust | S1 p99, one core | 1.363 [0.881, 1.737] | 1.068 [0.922, 1.477] |
| Rust | S2 p99, two cores | 1.564 [0.887, 2.432] | 0.944 [0.616, 1.589] |

**Go's S6 is no worse in a new session.** In the race its p99 was above 0.43 ms in 9 of 24 blocks and the old program's in 1 of 24, a
border that we chose after we had seen the data. So we fixed the border and ran S6 alone, 48 new paired blocks: 8 of 48 against 6 of 48
(Fisher, one-sided, p 0.39), and a p99 of 1.011 [0.945, 1.051]. Both programs have the slow state, so it comes from the machine
or from something that they share. Go had searched for it on the VPS and found nothing in its program either.
Rust's two figures were worse in the first session and not in the second.

Two losses are real and allowed: S2 CPU of Blood on two cores 1.049 [1.025, 1.087] over 24 blocks, and its S1max 0.979 [0.974, 0.985].

## A repair of Rust after the race

Rust left bytes behind a TCP urgent mark in the socket, against TUNNEL-12. The case for it came with contract v2.3.10, after the
programs of the race were built. The repair (`2b23a5e`) ran against `a3891bd` in 12 blocks of its own, new over old:

- S2 CPU on two cores 1.047 [1.004, 1.073], 0.199 to 0.207 ms. On one core 1.027 [0.991, 1.061].
- Every other headline metric within 2.5 %. S5 by the control group 0.995 [0.985, 1.044].

We had said before that a loss of more than 3 % would send the repair back. It stays all the same, because the contract demands it and
the loss is inside the limit of 10 %. Rust gets the task to win the time back. The table below shows Rust without the repair.

The same session measured `a3891bd` once more. Its S1 p99 on one core was 0.332 ms and its S2 p99 on two cores 0.885, against 0.483 and
1.303 in the acceptance race. That points to the machine, and it does not prove it, because round three's program was not there.

## Standings after round four

Medians of the first 12 blocks. Bold is the best where the paired interval against both others excludes 1.

| Metric | Go | Rust | Blood |
| --- | ---: | ---: | ---: |
| S1max, requests/s | **156,700** | 133,800 | 145,500 |
| S7, requests/s at twice the load | **90,800** | 68,500 | 88,000 |
| S1, CPU ms for 1,000 requests, one core | 41.5 | 42.0 | 40.2 |
| the same, two cores | 45.1 | 47.0 | **44.0** |
| the same, one core, LAN delay | 21.5 | 20.8 | **20.2** |
| S2, CPU ms for each tunnel, one core | 0.173 | 0.169 | 0.176 |
| the same, two cores | **0.181** | 0.205 | 0.200 |
| the same, one core, LAN delay | 0.132 | 0.126 | **0.120** |
| S2, median time to open a tunnel in ms, two cores | **0.411** | 0.433 | 0.428 |
| S3, CPU ms for each GiB, download | 87.6 | 88.0 | 85.1 |
| S3, CPU ms for each GiB, upload | 93.3 | 91.2 | **87.4** |
| S4, CPU ms for each GiB, one core | 77.7 | 78.5 | 75.6 |
| S4, seconds for the same bytes, two cores | 3.64 | 3.70 | 3.61 |
| S5, MiB with 1,600 tunnels, control group | 8.8 | **7.5** | 7.6 |
| S6, p99 in ms | 0.306 | 0.305 | 0.287 |
| S6, peak memory in MiB | 139 | **135** | 165 |
| S8, start-up in ms | **18.6** | 19.4 | 19.0 |

The order changed in one place: Go went from last to first in S1max. All three keep 98 to 99 % of their best throughput
under overload.

**S4 on two cores no longer ranks the proxies.** In every row of the new programs the load generator used 79 to 84 % of
its CPUs, and the lab calls it limited from 70 % on. So the three times say what the generator can do. In S3 it was over that
border in all of Blood's rows and in some of the others, so this page gives no rates for S3. The CPU figures do not depend on it.

## Limits

One laptop with Linux, and a load generator on the same machine. Most gains come from the way the proxies use Linux
system calls, so these figures say nothing about macOS. The proxies are three programs by three threads; the figures do
not separate a language from its implementation.
