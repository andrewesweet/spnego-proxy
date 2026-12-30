# Results of the last exchange and of Goose's round two

Go and Blood took one more idea from another port each, and it cut their peak memory with slow clients to about 40 %. Rust adopted nothing
and paid nothing for its repairs. Goose, in its second and last round, gained in every scenario but start-up, and is above one limit.

Two races ran on the laptop on 30 December 2026 under the rules in [optimise.md](optimise.md), each with 16 paired blocks.

| Race | New | Old | Rows | Repeated |
| --- | --- | --- | ---: | ---: |
| Last exchange | Go `199638a1`, Rust `8cf4977e`, Blood `d9b00dae` | the end of round six | 1,502 | 62 |
| Goose, round two | `d5cf206e` | the end of its round one | 490 | 10 |

A row was repeated when something else ran on the machine. No row was invalid. All intervals below are 95 % intervals from the resampling of
our own script, for ratios of new over old in the same block.

## The last exchange

| Port | Metric | Ratio | Old | New |
| --- | --- | --- | ---: | ---: |
| Go | S6, peak memory in MiB | 0.376 [0.374, 0.382] | 87 | 33 |
| Blood | S6, peak memory in MiB | 0.407 [0.356, 0.479] | 77 | 31 |
| Rust | S6, peak memory in MiB | 0.994 [0.979, 1.013] | 26 | 26 |

- **The idea came from Rust.** Its proxy in round six also stopped the receive buffer on the side of the server from growing while the client
  was slow. Go and Blood do that now too. It needs Linux 5.14.
- **Blood pays a little for it.** S1max is 0.989 [0.978, 0.993], and CPU for small requests 1.011 [1.007, 1.025] on one core and
  1.022 [1.012, 1.028] with the LAN delay.
- **Harm.** Nothing is outside the limits. The largest loss in any median is 4.6 %, in a p99 of Blood whose interval includes 1.
- **One idea of Blood failed.** A lighter set-up of tunnels stayed below the 3 % that the filter race asks for, at 0.997 on one core,
  0.964 on two and 0.977 with the LAN delay. It is not in the program.

## Goose, round two

| Metric | Ratio | Old |
| --- | --- | ---: |
| S1max, requests/s | 1.118 [1.109, 1.128] | 156,800 |
| the same with a changing field | 1.136 [1.114, 1.144] | 154,000 |
| S7, requests/s at twice the load | 1.113 [1.073, 1.132] | 96,800 |
| S1, CPU ms for 1,000 requests, one core | 0.933 [0.920, 0.943] | 38.7 |
| the same, two cores | 0.931 [0.928, 0.943] | 42.4 |
| the same, one core, LAN delay | 0.862 [0.848, 0.882] | 18.7 |
| S2, CPU ms for each tunnel, one core | 0.989 [0.983, 0.998] | 0.147 |
| S3, CPU ms for each GiB, download | 0.913 [0.904, 0.940] | 87.2 |
| S3, CPU ms for each GiB, upload | 0.955 [0.940, 0.970] | 89.1 |
| S4, CPU ms for each GiB, one core | 0.908 [0.895, 0.926] | 81.2 |
| S4, time of the transfer in s, two cores | 0.696 [0.687, 0.709] | 5.26 |
| **S4, CPU ms for each GiB, two cores** | **1.230 [1.215, 1.268]** | 82.2 |
| S5, MiB with 1,600 tunnels, control group | 0.932 [0.929, 0.933] | 8.2 |
| S6, peak memory in MiB | 0.293 [0.291, 0.296] | 80.2 |
| S8, start-up in ms | 1.000 [0.988, 1.012] | 16.7 |

- **One metric is above the limit of 10 %.** A bulk transfer on two cores costs 23 % more CPU. Goose now spreads its clients over both
  cores, so the transfer is 30 % faster. The orchestrator accepts it as a trade, because the CPU for each GiB is now about the same as Go's.
- **The first version of larger pipes was worse on two cores,** by a factor of 2.5. One loop
  had most of the tunnels and too few pipes for them. The final program keeps the number of pipes and makes some of them larger.
- **Two ideas came from the others:** Rust's pattern of the last request, and the held receive buffer. The profile for the compiler
  uses the lab's scenarios, as those of the other ports do.

## Repairs that every port needed

The bound for slow clients makes the proxy wait until the client has taken what was sent. Reviews by a second model and one new check of
the lab found places where that wait hurt an honest client. Each port was checked for all of them and repaired where it had them:

- a client that sends a large second request before it reads the first answer,
- a server that takes one connection at a time,
- one urgent byte from the client,
- a short `-response-timeout`,
- a slow client that keeps its place when `-max-conns` is reached,
- a stopping proxy with a short `-drain-timeout`.

No race would have shown any of these. The contract got one new rule, HTTP-20, one new demand, FEAT-RULE-73, and 18 cases for the first
of them (v2.3.12). All four programs pass the 681 cases of the contract, with one and with two workers. The demand FEAT-AUTH-10 (P2) has
no check in the lab.

## Limits

The limits of [round six](results-round-six.md) apply here too. The two races had different programs in them, so the ratios of one must not
be compared with those of the other. The standings of all four come from the final race.
