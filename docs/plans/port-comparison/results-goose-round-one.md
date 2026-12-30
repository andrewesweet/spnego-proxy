# Results of Goose's first round

Goose gained on every metric that it had named, and lost nowhere beyond the limits. It worked alone in this round and saw nothing of the other ports.

The race ran on the laptop on 30 December 2026 under the rules in [optimise.md](optimise.md), with 16 paired blocks: the end of round one
(`ebf2521`) against the baseline (`789fc0d`). Of 503 rows, 23 were discarded because something else ran on the machine, and were repeated. No row
was invalid. The first try at the LAN part ended when a daily job of the laptop used up its memory. That part ran again from its start, and nothing of the first
try is in these figures.

## Gains on the named metrics

Ratios are new over old with the 95 % interval. After Holm correction p is 0.0003 for each metric of S1max with equal heads, S2, S3, S4, S5 and S8. The
intervals of S6 and of S1max with a changing field come from the resampling of our own script.

| Metric | Ratio | Old | New |
| --- | --- | ---: | ---: |
| S1max, requests/s | 1.329 [1.325, 1.331] | 117,700 | 156,800 |
| the same with a changing field | 1.317 [1.307, 1.334] | 116,800 | 154,100 |
| S2, CPU ms for each tunnel, one core | 0.886 [0.875, 0.891] | 0.166 | 0.146 |
| the same, two cores | 0.864 [0.857, 0.883] | 0.171 | 0.147 |
| the same, one core, LAN delay | 0.822 [0.813, 0.832] | 0.122 | 0.101 |
| S3, CPU ms for each GiB, download | 0.317 [0.307, 0.320] | 269.5 | 85.5 |
| S3, CPU ms for each GiB, upload | 0.319 [0.315, 0.324] | 275.1 | 87.6 |
| S4, CPU ms for each GiB, one core | 0.418 [0.411, 0.423] | 194.1 | 80.9 |
| S5, MiB with 1,600 tunnels, control group | 0.858 [0.857, 0.859] | 9.6 | 8.2 |
| S6, peak memory in MiB | 0.595 [0.594, 0.596] | 134.5 | 80.0 |
| S8, start-up in ms | 0.853 [0.845, 0.856] | 19.3 | 16.5 |

Two metrics that Goose had not named moved too: S7 at twice the load rose by 1.206 [1.194, 1.228] to 96,300 requests/s, and S1 CPU with the LAN delay fell
to 0.939 [0.924, 0.948].

## Harm

28 of 28 metrics are within the limits. The largest loss with an interval that excludes 1 is S1 CPU on one core, 1.017 [1.011, 1.023].
S6 p99 of the quick clients had been in doubt after the filter race. It is at 1.043 [0.939, 1.118] now, inside its limit of 25 %.

## A fault that no race and no check of the lab showed

The bound for slow clients can make a client hang that sends a GET and then a large POST on one connection, and reads nothing until the POST
has gone. A review found it in Go, when that bound was carried over to the released version. All four ports have such a bound. Each thread
looks for the fault in its own port and repairs it before the final race.

## Limits

The limits of [round six](results-round-six.md) apply here too: one laptop, Linux only, and one implementation for each language. Goose raced only against itself
here. The standings of all four come from the final race.
