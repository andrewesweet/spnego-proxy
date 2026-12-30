# The closing round

Goose went last and could use what the other three had found in six rounds. They have not seen the ideas of its round two. The exercise asks about languages
and not about who went last, so one closing round gives all four the same pool. The operator approved it on 30 December 2026, as an
exception to the limit of six rounds.

The same text goes to all four language threads. The rules of [optimise.md](optimise.md), the machine rules of [round-two.md](round-two.md)
and the measures of [round-four.md](round-four.md) stay in force.

## The pool

It is closed. Nothing is added after the start.

- The ideas of rounds [one](ideas-round-one.md), [two](ideas-round-two.md), [three](ideas-round-three.md), [four](ideas-round-four.md),
  [five](ideas-round-five.md) and [six](ideas-round-six.md).
- Those of Goose, [round one](ideas-goose-round-one.md) and [round two](ideas-goose-round-two.md), with the last exchange.
- `counts-before-closing-round.md`: what each of the four programs does for a request, a tunnel and a GiB. Some differences come from
  the first design of a proxy and stand in no list. A difference on that page counts as an idea.

## Rules

1. **Only the pool.** An idea of your own does not go in, however good it is. Write it down for the report. Choosing the constants of an idea
   from the pool is allowed, with at most three variants in a race.
2. **Answer every idea** in one table in `LOG.md`: had it, adopted, tried without a gain, or not practical in this language. An earlier answer
   may stand if it still holds. Look again at ideas that you turned down on a guess or a count alone, and at those that failed beside code that
   has changed since. For each line of the counts where another program needs 10 % less, say why, and what you did about it.
3. **One idea for each commit,** and it stays only by the filter rule: 3 % on its target, and no other headline metric more than 3 % worse. Hand in
   binaries for one filter race, all at once.
4. **Nobody reads** the branches, pull requests, code or logs of another port. The pool is all there is.
5. **Compilers stay** at Go 1.27.5, Rust 1.101.0 and Goose `939062aa`. Blood moves to 0.0.28 before this round, by the wish of the operator. That
   move is raced as a program of its own, so its effect stays apart from the ideas.
6. **One review** by Astra for each language, one pull request, and all checks: `conform` with one and with two workers, `native`, `live`, and the
   port's own tests.
7. **A thread that finds nothing says so** and keeps its program. That is a full result.

## The end

An acceptance race decides on each port under the limits for harm. Then the final race runs again, with the baselines, and with the workloads
that no thread has seen. The race of 30 December stays in the report as the state before this round.
