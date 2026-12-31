# Standings before the closing round

Goose leads the other three in most of the loads, Rust has the smallest idle tunnels, and Blood finishes a bulk transfer on two cores
first. Among Go, Rust and Blood the order changes with the load, and most gaps are below 10 %.

The race ran on the laptop on 30 and 31 December 2026 in two sessions with different orders, 16 paired blocks each, so 32 for every
program. It had 4,033 rows. None was invalid, and 193 were repeated because something else ran on the machine. The medians of the two
sessions lead to the same order in every CPU and throughput metric between Goose and the rest.

| Port | Baseline | Now |
| --- | --- | --- |
| Go 1.27.5 | tag `baseline/go` | `199638a1` |
| Rust 1.101.0 | tag `baseline/rust` | `8cf4977e` |
| Blood 0.0.25 | tag `baseline/blood` | `d9b00dae` |
| Goose `939062aa` | tag `baseline/goose` | `d5cf206e` |

Each cell gives the median of the baseline and the median of now. **Bold** leads all three others: the 95 % interval of the ratio in the
same block excludes 1 against each of them.

| Metric | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| S1max, 1,000 requests/s | 14.5 → 157.6 | 86.6 → 166.5 | 93.5 → 164.0 | 117.8 → **174.4** |
| the same with a changing field | 14.4 → 156.4 | 85.9 → 166.1 | 92.3 → 162.6 | 116.7 → **174.8** |
| S7, 1,000 requests/s at twice the load | 11.3 → 91.4 | 56.1 → 91.7 | 61.3 → 89.9 | 79.1 → **106.4** |
| S1, CPU ms for 1,000 requests, one core | 106.2 → 41.0 | 50.5 → 37.6 | 45.5 → 38.5 | 37.9 → **36.1** |
| the same, two cores | 136.3 → 44.3 | 56.2 → 42.5 | 49.7 → 42.2 | 41.8 → **39.5** |
| the same, one core, LAN delay | 99.7 → 21.0 | 30.5 → 17.7 | 26.5 → 18.4 | 20.0 → **16.3** |
| S1, p99 in ms, one core | 0.56 → 0.31 | 0.33 → 0.29 | 0.33 → 0.30 | 0.30 → 0.29 |
| S2, CPU ms for each tunnel, one core | 0.330 → 0.171 | 0.251 → 0.173 | 0.242 → 0.175 | 0.168 → **0.146** |
| the same, two cores | 0.470 → 0.177 | 0.349 → 0.185 | 0.281 → 0.185 | 0.166 → **0.143** |
| the same, one core, LAN delay | 0.316 → 0.129 | 0.205 → 0.124 | 0.187 → 0.119 | 0.122 → **0.098** |
| S3, CPU ms for each GiB, download | 403 → 88.0 | 396 → 86.5 | 367 → 82.8 | 271 → **78.7** |
| S3, CPU ms for each GiB, upload | 373 → 91.2 | 395 → 88.8 | 379 → 85.3 | 274 → **82.9** |
| S4, CPU ms for each GiB, one core | 440 → 77.4 | 438 → 77.5 | 395 → 76.2 | 195 → **74.0** |
| the same, two cores | 480 → 108 | 442 → 113 | 399 → 105 | 192 → **102** |
| S4, time of the transfer in s, two cores | 18.5 → 3.68 | 14.2 → 3.77 | 25.4 → **3.65** | 12.4 → 3.71 |
| S5, idle tunnels, MiB of the control group | 104.5 → 8.9 | 58.7 → **7.4** | 37.1 → 7.7 | 9.6 → 7.7 |
| S6, peak memory in MiB | 145.7 → 32.7 | 135.2 → 26.3 | 158.5 → 31.1 | 134.4 → **23.4** |
| S6, p99 in ms | 0.58 → 0.29 | 0.28 → 0.29 | 0.28 → 0.29 | 0.28 → 0.29 |
| S8, start-up in ms | 39.3 → 17.2 | 43.9 → 16.9 | 41.7 → 16.6 | 19.4 → **16.5** |

- **Goose's lead is largest for tunnels and under overload:** 15 % less CPU for a tunnel than the next port on one core, 18 % less with
  the LAN delay, and 16 % more requests at twice the load. For small requests and bulk data it is 3 % to 8 %.
- **Goose came last and could read every idea of the others.** That probably explains part of its lead, and why its baseline was already far
  ahead of theirs. The closing round exists to remove part of this advantage.
- **p99 under mixed load did not improve.** In S6 it is 4 % higher than the baseline in Rust, Blood and Goose. The interval of Rust includes 1, and
  those of the other two begin at 1.000.
- **Two leads are too small to matter in use:** S8, where the four lie within 0.8 ms, and S4 on two cores, within 0.12 s of 3.7 s.

## Limits

All figures describe Linux under WSL on one laptop, with the frozen compilers above. Blood is measured with 0.0.25 here and moves to
0.0.28 in the closing round. The kept-back workloads did not run: the second session ended at 05:11 UTC, after their latest start. They run
once, after the closing round.

The Go program has a fault in one form of slow tunnel with a TLS upstream proxy, found after the race by new contract cases. Its repair is
in progress.
