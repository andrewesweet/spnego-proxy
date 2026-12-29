# Round five

The same text goes to all three language threads. The rules of [optimise.md](optimise.md), the machine rules
of [round-two.md](round-two.md) and the two measures of [round-four.md](round-four.md) stay in force.

All three gained more than 5 % on a named metric in [round four](results-round-four.md), so nobody has stopped by the rule.
A thread may stop now: that is step 3.

1. Merge the head of `lab/port-comparison` into your `compete/*` branch. It holds contract v2.3.10. The compilers stay as they are.
2. Answer every idea in [the list of round four](ideas-round-four.md) with evidence: adopted, already had it, tried
   without a gain, or not practical in this language. Answers do not use up the allowance.
3. Profile, and write down before any code which ideas could move one metric by 5 % or more, with the
   count or profile that says so. If there is none, say that and stop after the answers and the repairs.
4. Then up to eight ideas, one for each commit. Hand in binaries for a filter race as before.
5. Name the headline metrics in the pull request, before the acceptance race. Astra gives one review.

## What cannot be named

**S4 on two cores**, neither its time nor its CPU, as long as the load generator is at its limit there. All three proxies reach
that limit. The lab thread looks for a generator with more room. If it finds one, you all hear of it at once.

## Where each proxy is behind

- **Go:** memory in S5 by the control group, 8.8 MiB against 7.5, S1 CPU with the LAN delay, and upload in S3.
- **Rust:** S1max, 133,800 requests/s against 156,700, and S7. S2 CPU on two cores, 0.207 ms with the repair for urgent marks against 0.181.
  Four fifths of its time in S1max is in the kernel, so compare the system calls and wake-ups for each request, and
  what the runtime adds. Go's move of plain requests to an event loop is the idea to answer first.
- **Blood:** S1max against Go, S2 CPU on two cores, which grew by 5 % in round four, and peak memory in S6, 165 MiB against 135.

## Repairs before the ideas

They do not use up the allowance.

- **Go:** the slow state in the p99 of S6, 1.045 [1.008, 1.827]. Explain it, and repair it if it is yours.
- **Rust:** win back the time that the repair for urgent marks costs in S2. It adds a `setsockopt` and a `recv` for each socket of a tunnel.
- **Blood:** say where the 5 % of S2 CPU on two cores come from. `share` is meant to do nothing there.
