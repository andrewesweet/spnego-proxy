# Results of the closing round

Go gained most in small requests, Rust and Blood in tunnels, and Goose in idle memory. Goose still leads in most loads. One loss, the peak
memory of Blood, is over the limit of 5 %. The operator accepted it on 1 January 2027.

One race served as acceptance and as final race. It ran on the laptop from 31 December 2026, 21:10 UTC, to 1 January 2027, 04:30 UTC, in two
sessions with different orders, 8 paired blocks each, so 16 for each of the 12 programs. It had 2,994 rows. None was invalid, and 114 were
repeated because something else ran on the machine.

| Port | Baseline | 30 December | Final |
| --- | --- | --- | --- |
| Go 1.27.5 | tag `baseline/go` | `199638a1` | `cf11a86c` |
| Rust 1.101.0 | tag `baseline/rust` | `8cf4977e` | `b71e1fae` |
| Blood | tag `baseline/blood`, 0.0.25 | `d9b00dae`, 0.0.25 | `d9168012`, 0.0.28 |
| Goose `939062aa` | tag `baseline/goose` | `d5cf206e` | `0ea03336` |

Each final program passes the 245 wire demands of contract v2.3.13 with one and with two workers, run on the laptop on the program that raced.

## Standings

Each cell gives the medians of the baseline, of 30 December and of the final program. **Bold** leads all three others: the 95 % interval
of the ratio in the same block excludes 1 against each of them.

| Metric | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| S1max, 1,000 requests/s | 14.5 → 158.3 → 170.7 | 86.6 → 167.7 → 167.5 | 94.3 → 165.7 → 163.7 | 118.4 → 176.9 → **176.2** |
| the same with a changing field | 14.4 → 157.1 → 169.7 | 85.0 → 166.9 → 166.1 | 92.7 → 164.2 → 163.6 | 117.0 → 175.2 → **175.7** |
| S7, 1,000 requests/s at twice the load | 11.3 → 91.9 → 96.0 | 56.3 → 92.2 → 92.6 | 61.3 → 91.0 → 90.7 | 79.7 → 107.1 → **106.7** |
| S1, CPU ms for 1,000 requests, one core | 105.3 → 40.9 → 40.5 | 50.5 → 37.6 → 37.7 | 44.5 → 38.4 → 38.0 | 38.0 → 36.0 → **35.6** |
| the same, two cores | 136.6 → 44.4 → 43.4 | 56.2 → 42.3 → 42.8 | 49.5 → 42.2 → 41.7 | 41.9 → 39.5 → **39.2** |
| the same, one core, LAN delay | 99.1 → 20.7 → 19.8 | 30.6 → 17.5 → 17.7 | 26.4 → 18.1 → 18.2 | 20.1 → 16.0 → **15.7** |
| S1, p99 in ms, one core | 0.53 → 0.31 → 0.30 | 0.32 → 0.28 → 0.29 | 0.31 → 0.31 → 0.29 | 0.31 → 0.29 → 0.29 |
| S2, CPU ms for each tunnel, one core | 0.329 → 0.171 → 0.167 | 0.248 → 0.172 → 0.164 | 0.242 → 0.172 → 0.159 | 0.165 → 0.145 → **0.145** |
| the same, two cores | 0.470 → 0.176 → 0.171 | 0.348 → 0.185 → 0.174 | 0.278 → 0.177 → 0.163 | 0.165 → 0.142 → **0.140** |
| the same, one core, LAN delay | 0.318 → 0.129 → 0.124 | 0.205 → 0.124 → 0.116 | 0.186 → 0.117 → 0.110 | 0.122 → 0.097 → **0.097** |
| S2, p99 in ms, two cores | 1.34 → 0.70 → 0.68 | 0.97 → 0.76 → 0.77 | 0.81 → 0.68 → 0.66 | 0.68 → 0.64 → 0.61 |
| S3, CPU ms for each GiB, download | 405.1 → 87.6 → 88.0 | 402.8 → 87.5 → 88.0 | 368.2 → 84.0 → 83.3 | 270.4 → 80.6 → **80.8** |
| S3, CPU ms for each GiB, upload | 373.2 → 91.9 → 91.6 | 400.3 → 90.5 → 90.4 | 378.5 → 86.6 → 87.1 | 274.3 → 84.7 → **83.5** |
| S4, CPU ms for each GiB, one core | 441.0 → 75.8 → 76.4 | 439.1 → 76.5 → 76.1 | 400.7 → 76.7 → 76.2 | 194.4 → 74.5 → 74.9 |
| the same, two cores | 480.6 → 107.7 → 106.9 | 440.1 → 111.9 → 112.0 | 401.1 → 104.0 → **104.4** | 187.6 → 102.0 → 105.6 |
| S4, time of the transfer in s, two cores | 18.50 → 3.67 → 3.67 | 14.15 → 3.77 → 3.75 | 25.40 → 3.61 → 3.61 | 11.38 → 3.73 → 3.59 |
| S5, idle tunnels, MiB of the control group | 104.0 → 9.0 → 8.7 | 58.7 → 7.5 → 7.3 | 37.3 → 7.7 → 7.7 | 9.6 → 7.7 → 7.3 |
| S6, peak memory in MiB | 145.9 → 32.5 → 33.2 | 135.3 → 26.4 → 26.4 | 158.5 → 31.1 → 33.8 | 134.5 → 23.7 → **23.4** |
| S6, p99 in ms | 0.55 → 0.29 → 0.30 | 0.27 → 0.29 → 0.28 | 0.26 → 0.27 → 0.28 | 0.27 → 0.29 → 0.29 |
| S8, start-up in ms | 39.6 → 17.3 → 17.3 | 44.0 → 17.2 → 17.2 | 41.8 → 16.6 → 16.6 | 19.5 → 16.5 → **16.5** |

- **Goose leads in 13 of the 20 lines, and Blood in one.** The next port needs 9 % more CPU for a tunnel on one core and 15 % more on two.
- **Go's event loop now serves more small requests than Rust's and Blood's,** by 2 % and 4 %. It still takes most CPU for each of them
  at a fixed rate, and most idle memory.
- **Blood has passed Rust in tunnels:** 2 % less CPU on one core, 7 % on two, 5 % with the LAN delay.

## What the round changed

Final program over that of 30 December, in per cent, where the 95 % interval excludes 1. Plus is better.

| Metric | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| S1max | +8.3 | | | |
| the same with a changing field | +7.8 | | | |
| S7, requests at twice the load | +4.9 | | | |
| S1 CPU, one core, two cores, LAN delay | +1.2, +1.8, +4.1 | | | LAN +1.3 |
| S2 CPU, one core | +2.2 | +4.3 | +7.8 | |
| S2 CPU, two cores | +2.7 | +6.1 | +8.1 | |
| S2 CPU, LAN delay | +3.1 | +6.0 | +6.0 | |
| S4 on two cores, time | | | | +3.5 |
| S4 on two cores, CPU | | | | -3.3 |
| S5 | +3.6 | +2.9 | | +4.7 |
| S6, peak memory | | | -9.7 | |

Blood's figures hold the move from 0.0.25 to 0.0.28 as well. Its gain of 3.6 % in S1max from the filter race is gone, because the review
found that the saved look at a server connection let unasked bytes pass for an answer.

## Losses

A median loss of more than 5 % with an interval that excludes 1 needs a decision. For a p99 the limit is 25 %. Two intervals were wide,
so the 12 extra blocks that the rules allow once ran for both. Ratios are final over 30 December, less is better.

| Metric | Race, 16 blocks | Extra, 12 blocks | All 28 | Limit |
| --- | --- | --- | --- | --- |
| Blood, S6 peak memory | 1.097 [1.007, 1.147] | 1.007 [0.826, 1.206] | 1.088 [0.991, 1.148] | Over it in the race |
| Rust, S2 p99 on two cores | 1.084 [1.000, 1.408] | 1.117 [0.924, 1.144] | 1.101 [1.008, 1.135] | Within it |

- **Blood** went from 31.1 to 33.8 MiB in the race. Single runs of both programs lie between 25 and 49 MiB. The probable cause is the
  stock of larger read buffers that came with the cheaper tunnel setup. We did not prove it. The older test, a whole interval above a loss
  of 10 %, fails too. The operator accepted the loss, for the 6 to 8 % less CPU for a tunnel that Blood gained in the same round.
- **Rust** went from 0.75 to 0.79 ms over all 28 blocks. Beside that, single runs have a p99 of 7 to 30 ms: 6 of 28 with the final
  program and 3 of 28 with that of 30 December. The sample is too small to call this a difference between the two.

## Workloads that nobody had seen

Before the rounds began, two sets of workloads were put aside. Other sizes, numbers of connections and pieces, the same scenarios. No
language thread knew them. They ran on 1 January 2027 with the baseline and the final programs, 16 paired blocks each. Four scenarios of
the second set ran twice: the lab's own server had failed on them with some programs, and was repaired in `9fa698e1`. The 1,845 rows
used here are all valid, and 53 of them were repeated because something else ran on the machine. The values stay out of this page, so the table has only ratios.

Final over baseline in the same block. Less is better, except for requests/s. A question mark means that the interval includes 1.

| Metric | Set | Go | Rust | Blood | Goose |
| --- | --- | ---: | ---: | ---: | ---: |
| S1max, requests/s | 1 | 9.22 | 1.83 | 1.64 | 1.46 |
| | 2 | 1.65 | lab limit | lab limit | 1.31, 3 blocks |
| S1, p50 | 1 | 0.65 | 0.94 | 0.96 | 0.98 |
| | 2 | 0.80 | 0.90 | 0.90 | 0.92 |
| S1, CPU | 1 | 0.36 | 0.73 | 0.79 | 0.87 |
| | 2 | 0.81 | 0.69 | 0.74 | 0.85 |
| S2, p50 | 1 | 0.82 | 0.84 | 0.85 | 0.97 |
| | 2 | 0.82 | 0.85 | 0.86 | 0.98 |
| S2, CPU | 1 | 0.51 | 0.66 | 0.66 | 0.87 |
| | 2 | 0.52 | 0.66 | 0.66 | 0.88 |
| S3, CPU, download | 1 | 0.30 | 0.54 | 0.67 | 0.73 |
| | 2 | 0.99 | 0.19 | 0.23 | 0.35 |
| S4, time of the transfer | 1 | 0.92 | 0.31 | 0.20 | 0.92 |
| | 2 | 0.16 | 0.16 | 0.19 | 0.64 |
| S5, idle memory | 1 | 0.08 | 0.12 | 0.21 | 0.76 |
| | 2 | 0.08 | 0.12 | 0.21 | 0.76 |
| S6, peak memory | 1 | 0.93 | 0.22 | 0.25 | 0.18 |
| | 2 | 0.26 | 0.21 | 0.25 | 0.18 |
| S6, p99 | 1 | 0.42 | 1.04 | 1.02? | 1.09 |
| | 2 | 0.54 | 0.91 | 1.03? | 1.02? |

- **The gains were not made to fit the known loads.** In 73 of the 78 cells with a ratio the final program is better. The other
  five are all S6 p99: two losses, of 4 % for Rust and 9 % for Goose, and three without a clear change.
- **The order of the ports changes where the loads differ most.** In the first set Blood finishes the S4 transfer in the shortest time.
  Rust takes 1.6 times as long, Goose 3.4 and Go 4.6 times. With the known loads the four lie within 5 %.
- **Go falls back in the second set.** It uses 2.1 times the CPU of Goose for a request in S1, and 3.9 times that of Rust for a GiB in S3.
  One form of transfer still goes the old way there: its S3 figures did not move. We have not looked for the cause.
- Goose keeps its lead in S1max, and in tunnels: the others need 10 to 16 % more CPU for each.
- "Lab limit" marks loads at which the lab's own programs were busy first, so the rate says nothing about the proxy.

## Limits

All figures describe Linux under WSL on one laptop, with the frozen compilers above. With 33 metrics for each of four ports, about seven
intervals exclude 1 by chance alone. So a single small change near the edge of its interval proves little. The repairs after the reviews
were measured here for the first time, together with the ideas.
