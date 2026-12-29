# Results of round five

Rust gained on all three metrics that it had named, and Blood on its one. Go named none, because no idea of its round held.
The race ran on the laptop on 29 December 2026 under the rules in [optimise.md](optimise.md): 12 paired blocks, end of round five
(Go `61afbf8`, Rust `f64af05`, Blood `9f9e0b0`) against round four (Go `41b585b`, Rust `2b23a5e`, Blood `0f6d80f`). Twelve more
blocks of S1, S2 and S6 on one core, and of S1 with the LAN delay, followed for intervals that were too wide. Of 1,494 rows, 126 were
discarded because something else ran on the machine, and were repeated. No row was invalid.

## Gains on the named metrics

Ratios are new over old with the 95 % interval. For Rust p is 0.0015 after Holm correction for each.

| Port | Metric | Ratio | Old | New |
| --- | --- | --- | ---: | ---: |
| Rust | S1max, requests/s | 1.235 [1.207, 1.254] | 134,200 | 166,100 |
| Rust | S1, CPU ms for 1,000 requests, LAN delay | 0.787 [0.729, 0.828] | 22.8 | 17.9 |
| Rust | S8, start-up in ms | 0.878 [0.869, 0.886] | 19.3 | 16.9 |
| Blood | S6, peak memory in MiB | 0.464 [0.464, 0.465] | 165.5 | 76.9 |

- **Rust** sends a request that looks like the one before a short way. Its S7 at twice the load rose with it, 1.337 [1.310, 1.349].
- **Blood** holds for a slow client about what that client takes in a tenth of a second. The interval of its metric comes from the
  resampling of our own script, because the lab's report does not pair peak memory. All 24 pairs lie between 0.46 and 0.48.
- **Blood's S1max** rose by 4.2 % [3.4, 4.7], under the border of 5 % that we set for a gain.

## With a field that changes in each request

Many clients send a new trace id with each request. A new scenario shows whether a gain needs requests that repeat.

| Port | S1max, new over old | Requests/s |
| --- | --- | ---: |
| Go | 1.005 [0.992, 1.011] | 155,400 |
| Rust | 1.243 [1.228, 1.250] | 164,400 |
| Blood | 1.006 [1.001, 1.014] | 147,100 |

Rust's first form of the short way lost 4 % here. The one that raced leaves gaps for the values that change. Blood's gain on S1max
is only there when all fields repeat.

## Harm

| Port | Metrics within the limits | Still open |
| --- | ---: | --- |
| Rust | 28 of 28 | none |
| Blood | 28 of 28 | S2 p99 needed a session of its own, see below |
| Go | 25 of 28 | S1 p99, S2 p99 and S2 CPU, all on two cores |

**Go's three open metrics say what the measurement can do.** Its two programs differ only in comments, and no Go token differs. Still S2 p99
on two cores came out at 1.788 [1.025, 2.225] over 12 blocks. So we ran no more blocks for them.

**Blood's S2 p99 on one core** was 1.216 [1.019, 1.417] over 24 blocks. In nearly all slow blocks other programs used 0.15 cores or
more, and that had hit the new program 12 times and the old one 7 times. We saw this pattern only in the data. So the two programs
ran alone in 24 new blocks: 1.013 [0.976, 1.059].

**Later we found the other program.** T3 Code, which runs our agents, fetched from Git every 30 to 31 seconds. That took about one second
of CPU, and it hit 43 of the 48 blocks of S2. A run that was hit had 1.7 times the p99 of a clean one. The fetch is off during races now, and the
lab repeats a hit run of S1, S2 or S6 by itself ([#454](https://github.com/andrewesweet/spnego-proxy/pull/454)).

## A fault that is older than this round

With one worker and 600 busy tunnels, Blood mostly left 4 of 12 new CONNECTs without an answer for 5 seconds. Round four's program fails in the same
way, 5 of 5 runs each, and all pass with two workers. Go and Rust pass all their runs. A loop took one waiting client each time the
kernel named the listener, and that was once in two or three turns. The repair has a race of its own.

## Standings after round five

Medians. Bold is the best where the paired interval against both others excludes 1.

| Metric | Go | Rust | Blood |
| --- | ---: | ---: | ---: |
| S1max, requests/s | 156,500 | **166,100** | 151,900 |
| the same with a changing field | 155,400 | **164,400** | 147,100 |
| S7, requests/s at twice the load | 89,800 | 91,300 | 88,600 |
| S1, CPU ms for 1,000 requests, one core | 42.8 | **38.9** | 40.4 |
| the same, two cores | 44.4 | **42.5** | 43.3 |
| the same, one core, LAN delay | 21.3 | **17.9** | 20.4 |
| S2, CPU ms for each tunnel, one core | **0.171** | 0.177 | 0.177 |
| the same, two cores | 0.189 | 0.190 | 0.183 |
| the same, one core, LAN delay | 0.130 | 0.126 | **0.119** |
| S2, median time to open a tunnel in ms, two cores | 0.412 | 0.424 | 0.418 |
| S3, CPU ms for each GiB, download | 87.2 | 89.0 | 86.4 |
| S3, CPU ms for each GiB, upload | 92.3 | 91.9 | 89.8 |
| S4, CPU ms for each GiB, one core | 78.0 | 77.8 | 76.2 |
| S5, MiB with 1,600 tunnels, control group | 8.8 | **7.4** | 7.6 |
| S6, p99 in ms | 0.269 | 0.266 | 0.306 |
| S6, peak memory in MiB | 139 | 135 | **77** |
| S8, start-up in ms | 18.2 | **16.9** | 19.0 |

Rust went from last to first in S1max. In S7 the three are level now. S4 on two cores is not in the
table, because the load generator is at its limit there.

## Limits

One laptop with Linux, and a load generator on the same machine. Most gains come from the way the proxies use Linux system calls, so
these figures say nothing about macOS. The proxies are three programs by three threads; the figures do not separate a language from its
implementation. Blood's Kerberos layer was still 791 lines of C in this race.
