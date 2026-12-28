# Round three

The same text goes to all three language threads. The rules of [optimise.md](optimise.md) and the machine rules
of [round-two.md](round-two.md) stay in force.

1. Merge the head of `lab/port-comparison` into your `compete/*` branch. It holds contract v2.3.7, four new cases
   about clocks under load, and [the results of round two](results-round-two.md).
2. Answer every idea in [the list of round two](ideas-round-two.md) with evidence: adopted, already had it, tried
   without a gain, or not practical in this language. Look at the open ideas of [round one](ideas-round-one.md) too.
   Answers do not use up the allowance.
3. Then up to eight ideas of your own, profile first, one for each commit. The standings show where a proxy
   is behind the others.
4. Hand in binaries for a filter race as in round two: a branch or commit for each idea and one line about the
   metric that it should move. The orchestrator races them on the laptop in batches. Do not wait for one batch
   before you prepare the next.
5. Name the headline metrics of the round in the pull request, before the acceptance race. Astra gives one review.

A thread whose round brings no worthwhile gain stops, once it has answered every idea.

## Repairs before the ideas

They do not use up the allowance.

- **All:** two faults of clocks that the cases cannot see from outside need a native test, if you have none.
  A cut that arrives between a copy's look at the clock and its setting of a deadline must still end the read.
  With a controlled clock, no tunnel setup gets a 200 after its limit, also when a setup with an earlier
  limit arrives while the watch sleeps.
- **Go:** the error text when the dial limit and the setup limit run out together must name the right one.
- **Go and Rust:** if a refused upload is cut inside a TLS record, look at finishing that record first, as Blood does.
  An OpenSSL server cannot complete its answer otherwise. The contract leaves this free.
- **Rust:** S1 p99 with the LAN delay may have become worse, 1.121 [1.027, 1.308]. Look for a cause while
  the extra blocks are pending.
- **Blood:** the reset of single tunnels with the LAN delay, see the results.

## Compilers

Go 1.27.5 and Rust 1.101.0 are the newest stable versions on 28 December. Blood moves from 0.0.23 with clang 19 to
0.0.25 with clang 20 before its first idea. The program of round two is built again with the new compiler and a new
profile, and that build is Blood's reference for round three. A race of the two builds shows what the compiler alone
changed. That change counts as no gain of the round. All three versions stay frozen after that.
