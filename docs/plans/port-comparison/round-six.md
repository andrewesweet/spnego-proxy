# Round six, the last one

The same text goes to all three language threads. The rules of [optimise.md](optimise.md), the machine rules of
[round-two.md](round-two.md) and the measures of [round-four.md](round-four.md) stay in force.

Go had no gain in [round five](results-round-five.md), so it has stopped by the rule, and it only answers the new ideas. Rust and Blood gained.
Six rounds are the most that we agreed on. What is merged at the end of this one goes to the final race.

1. **Answer every idea in [the list of round five](ideas-round-five.md)** with evidence. Two look large for others:
   - Blood's bound for slow clients. Go and Rust hold 139 and 135 MiB in S6, Blood 77.
   - Rust's pattern with gaps for the values that change. Blood parses 5,900 instructions for each request, and its present short way ends at
     the first changed field.
2. **Conventions become types.** The list of each thread is its own, from the clean-up of the comments. One commit each. A change on
   the hot path goes through a race, and no headline metric may get more than 3 % worse. If one does, the change goes and its test stays.
3. **[Own code in the own language](optimise.md#own-code-in-the-own-language).** That concerns Blood: its Kerberos layer in C goes. Its loss of speed, if any,
   is accepted and stated.
4. **New ideas** only from Rust and Blood, up to four each, and only with a count or profile that says 5 % of one metric.
5. Name the headline metrics in the pull request, before the acceptance race. Astra gives one review.

**S6 peak memory can be named.** S4 on two cores still cannot. Each S1max idea is raced with equal heads and with a changing field, and it has to hold in
both.

Goose is not part of this round. Its thread starts on its own, see [goose.md](goose.md).
