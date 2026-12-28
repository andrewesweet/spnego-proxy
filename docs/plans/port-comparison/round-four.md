# Round four

The same text goes to all three language threads. The rules of [optimise.md](optimise.md) and the machine rules
of [round-two.md](round-two.md) stay in force.

1. Merge the head of `lab/port-comparison` into your `compete/*` branch. It holds contract v2.3.8, version 3 of S7,
   and [the results of round three](results-round-three.md). The compilers stay as they are.
2. Answer every idea in [the list of round three](ideas-round-three.md) with evidence: adopted, already had it, tried
   without a gain, or not practical in this language. Answers do not use up the allowance.
3. Profile, and write down before any code which ideas of your own could move one metric by 5 % or more, with the
   count or profile that says so. If there is none, say that and stop after the answers. That is a good result too.
4. Then up to eight ideas, one for each commit. Hand in binaries for a filter race as before.
5. Name the headline metrics in the pull request, before the acceptance race. Astra gives one review.

## Two measures that changed

- **S5 is judged by the control group** (`active_cgroup_mib`), which includes kernel memory. The PSS of the process is shown
  beside it and wins nothing. A step that only moves pages of the program file into the page cache is no gain.
- **S4 on two cores is judged with its time.** Less CPU for each GiB does not count as a gain if the same bytes take
  longer by more than 3 %.

## Where each proxy is behind

- **Go:** S1max, S1 CPU with the LAN delay, and memory in S5 by the control group.
- **Rust:** S1max, S2 CPU on two cores, upload in S3. The echo of S5 took 27 ms instead of 20, because every
  tunnel had been at rest. Look for a cheaper way to wake many at once.
- **Blood:** the time of S4 on two cores, where it uses only one of them, memory in S5 against Rust, and start-up.

## Repairs before the ideas

They do not use up the allowance.

- **Go:** the octets of the 2xx head set the idle clock of a tunnel back when they are written late, because the
  client's receive buffer is full. TUNNEL-16 counts bytes of the tunnel only.
- **Go:** S1 p99 may have become worse, 1.070 [1.013, 1.350] on one core. Explain it or take the change back.
- **All:** check that with TLS to the upstream proxy an end, a late session ticket and a key update leave the idle clock alone.
