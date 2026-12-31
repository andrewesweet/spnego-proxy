# What the kernel does for the four programs, before the closing round

This page completes [the counts before the closing round](counts-before-closing-round.md), which show only the work inside the programs.
It is for the final report and **not part of the pool** of the [closing round](closing-round.md). It gives no times and no advice.

The heads are the same: Go `199638a1`, Rust `8cf4977e`, Blood `d9b00dae`, Goose `d5cf206e`. So are the loads.

## Instructions in the kernel

| Instructions in the kernel | Cores | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1max, equal heads, a request | 1 | 46,000 | 43,600 | 44,900 | 43,600 |
| S1max, equal heads, a request | 2 | 50,400 | 52,000 | 50,900 | 50,700 |
| S1max, a changing field, a request | 1 | 46,000 | 43,400 | 44,900 | 43,800 |
| S1max, a changing field, a request | 2 | 50,300 | 50,800 | 51,200 | 50,900 |
| S1, fixed rate, a request | 1 | 71,200 | 65,200 | 67,300 | 66,800 |
| S1, fixed rate, a request | 2 | 75,800 | 66,800 | 68,800 | 66,700 |
| S2, one tunnel | 1 | 415,000 | 355,000 | 361,000 | 346,000 |
| S2, one tunnel | 2 | 423,000 | 370,000 | 388,000 | 354,000 |

These are means of two runs on 31 December 2026. No request failed. The two runs differ by up to 1.2 % in S1max and S2 on one core, by up to
2.7 % on two cores, and by up to 4.2 % in S1. A smaller difference between two programs means nothing.

- For a request in S1max on one core the kernel runs about five to nine times as many instructions as the program, for a tunnel about four to
  seven times.
- The programs lie closer together in the kernel than in their own code. On one core the highest and the lowest are 6 % apart in S1max, 9 % in S1
  and 20 % in S2.
- Go is the highest in S1 and S2. In S1max on two cores the programs differ by up to 3.2 %, hardly more than two runs
  of one program.

## How counted

`perf` counts the instructions of the proxy in the kernel, between the end of the warm-up and the last answer. We divide by the requests or
tunnels that the upstream saw.

**The machine is Bravo**, with four cores of an i5-3570K and Linux 7.0.0-44. The laptop of the races gives no hardware counters under WSL,
and the VPS of the other counts does not open them. Another kernel would give other numbers, so compare only the programs with each other.

**The builds are for x86-64-v2**, because this processor has no AVX2. The release commands are otherwise the same, and Blood uses 0.0.25. We
compared the system calls of these builds with those of the race builds, with `strace` on the VPS. Without waits, `futex` and
`madvise`, a request or a tunnel makes the same calls to within 0.25. The number of those three changes from run to run by about as much as
from build to build. The instructions in the program differ in these builds, so for them the table of the other page stands.

## Limits

- **S1max on two cores is not full load.** Four CPUs allow no clean split. With two for the proxy, the other two cannot produce enough load, so
  the proxy is only about half busy and waits more often. On one core it has 98 to 100 % of its CPU to do. S1 and S2 have a fixed rate, so
  this limit does not touch them.
- **The kernel delivers on loopback at the cost of the sender.** So the numbers include the work of handing over what the proxy sends. The
  delivery to the proxy counts for the load generator.
- **The network is the ordinary loopback of the machine**, as it allows no private one. Its firewall rules may be in the numbers, for all four
  programs alike.
- Other services ran on the machine, at about a tenth of its CPU time. An interrupt that hits the proxy counts for the proxy.
