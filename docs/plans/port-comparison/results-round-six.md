# Results of round six

Go, Rust and Blood each gained on every metric that they had named, and none of them lost anywhere beyond the limits. It was the last round
for these three. Goose ran beside them for the first time, as an untuned baseline.

The race ran on the laptop in the night to 30 December 2026 under the rules in [optimise.md](optimise.md), with 16 paired blocks: end of round
six (Go `0d133e3`, Rust `2a4eb4c`, Blood `a8cc058`) against round five (Go `61afbf8`, Rust `f64af05`, Blood `9f9e0b0`), and Goose at `789fc0d`.
Of 1,778 rows, 98 were discarded because something else ran on the machine, and were repeated. No row was invalid.

## Gains on the named metrics

Ratios are new over old with the 95 % interval. After Holm correction p is 0.00006 or less for the rows about S1max and S8.

| Port | Metric | Ratio | Old | New |
| --- | --- | --- | ---: | ---: |
| Go | S6, peak memory in MiB | 0.629 [0.625, 0.632] | 138.8 | 87.4 |
| Go | S8, start-up in ms | 0.934 [0.925, 0.940] | 18.2 | 17.1 |
| Rust | S6, peak memory in MiB | 0.194 [0.193, 0.194] | 135.1 | 26.2 |
| Blood | S1max, requests/s | 1.080 [1.070, 1.089] | 152,800 | 165,400 |
| Blood | S8, start-up in ms | 0.865 [0.860, 0.871] | 18.9 | 16.4 |

The intervals of S6 come from the resampling of our own script, because the lab's report does not pair peak memory.

- **All three took an idea from another port.** The bound for slow clients that brought Go and Rust their memory was Blood's. Blood's
  requests/s come from Rust's pattern of the last request, and its start-up from Rust's way to make the key of the password.
- **Rust went further than Blood with the bound.** It also stops the receive buffer on the side of the server from growing. That is the
  difference between 80 and 26 MiB. It needs Linux 5.14.
- **Blood has no C of its own any more.** Its 791 lines for Kerberos went in this round, and no metric got worse beyond the limits.

With a field that changes in each request, S1max of Blood rose more, by 1.106 [1.095, 1.123] to 162,700 requests/s. Go stood at
1.000 [0.993, 1.007] and Rust at 1.000 [0.995, 1.007] (ratios of the new against the old program).

## Harm

28 of 28 metrics are within the limits for each of the three, and no extra blocks were needed. The five metrics of S7 are not among the 28.
None of them got worse by more than 1 %.

The largest losses with an interval that excludes 1 are small: Blood's memory with 1,600 tunnels rose by 0.9 % in the control group, and
Go's CPU for each tunnel by 0.8 %.

## Standings after round six

Medians. Bold is the best where the paired interval against each of the three others excludes 1.

| Metric | Go | Rust | Blood | Goose, baseline |
| --- | ---: | ---: | ---: | ---: |
| S1max, requests/s | 157,900 | **166,800** | 165,400 | 117,600 |
| the same with a changing field | 156,600 | **166,700** | 162,700 | 116,600 |
| S7, requests/s at twice the load | 92,700 | 92,500 | 91,300 | 79,700 |
| S1, CPU ms for 1,000 requests, one core | 41.3 | **37.1** | 38.2 | 38.2 |
| the same, two cores | 44.7 | 42.5 | 42.2 | 41.7 |
| the same, one core, LAN delay | 20.9 | **17.6** | 18.4 | 20.2 |
| S2, CPU ms for each tunnel, one core | 0.171 | 0.173 | 0.173 | **0.168** |
| the same, two cores | 0.177 | 0.191 | 0.187 | **0.168** |
| the same, one core, LAN delay | 0.129 | 0.124 | **0.117** | 0.121 |
| S2, median time to open a tunnel in ms, two cores | 0.409 | 0.425 | 0.419 | **0.393** |
| S3, CPU ms for each GiB, download | 87.5 | 86.5 | **82.0** | 269.5 |
| S3, CPU ms for each GiB, upload | 91.9 | 88.8 | **86.0** | 273.6 |
| S4, CPU ms for each GiB, one core | 76.4 | 76.4 | 75.5 | 195.5 |
| S5, MiB with 1,600 tunnels, control group | 8.9 | **7.4** | 7.7 | 9.6 |
| S6, p99 in ms | 0.284 | 0.295 | 0.293 | 0.270 |
| S6, peak memory in MiB | 87 | **26** | 77 | 134 |
| S8, start-up in ms | 17.1 | 16.8 | **16.4** | 19.1 |

- **Rust leads in S1max by less than 1 %** over Blood with equal heads, and by 1.7 % [1.4, 2.6] with a changing field.
- **Goose opens tunnels with the least CPU** in two of three settings, before any tuning. Its bulk transfers need two and a half to three
  times the CPU of the others, and its S1max is 26 to 29 % lower.
- S4 on two cores is not in the table, because the load generator is at its limit there for the first three.

## What follows

Go, Rust and Blood have no further round: six are the most that we agreed on. Goose is in its private first round. After it, it gets the
ideas of [all six rounds](ideas-round-six.md). At the same time the other three have the last exchange of [optimise.md](optimise.md): they
may adopt ideas of round six and of Goose's first round, and add none of their own. The final race waits until Goose has had two rounds.

## Limits

One laptop with Linux, and a load generator on the same machine. Most gains come from the way the proxies use Linux system calls, so
these figures say nothing about macOS. The proxies are four programs by four threads; the figures do not separate a language from its
implementation. Goose has had no round yet, so its column shows a starting point.
