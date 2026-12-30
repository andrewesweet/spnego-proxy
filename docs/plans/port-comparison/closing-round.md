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
3. **One idea for each commit,** and the [thresholds](#thresholds) below decide which ones stay.
4. **Nobody reads** the branches, pull requests, code or logs of another port. The pool is all there is.
5. **Compilers stay** at Go 1.27.5, Rust 1.101.0 and Goose `939062aa`. Blood moves to 0.0.28 before this round, by the wish of the operator. That
   move is raced as a program of its own, so its effect stays apart from the ideas.
6. **One review** by Astra for each language, one pull request, and all checks: `conform` with one and with two workers, `native`, `live`, and the
   port's own tests.
7. **A thread that finds nothing says so** and keeps its program. That is a full result.

## Thresholds

The operator approved these on 30 December 2026, before any thread had handed in a program. They replace the filter rule and the limit for
harm of [optimise.md](optimise.md) in this round only. What is left are mostly small gains, and the ports are often only a few
per cent apart. A rule that drops each gain below 3 % could keep a gap open that several of them close together.

**First filter race, 16 blocks: each idea by itself.** The interval of its target metric must exclude 1 in the right direction.

| Gain on the target | What happens |
| --- | --- |
| 3 % or more | It stays |
| 1 % to 3 % | It goes into the bundle |
| Less, or the interval includes 1 | It goes |

**Second filter race, 16 blocks: the bundle** on top of the ideas that stay, against the program without the bundle. It stays as a whole if at least
one of its target metrics gains 3 % or more and the interval excludes 1. A bundle is not taken apart and raced again.

**Harm in both races:** no other headline metric may be more than 3 % worse with an interval that excludes 1. That holds for each idea and for the
bundle. For a p99 the limits for gain and harm stay at 12.5 %.

**Harm in the acceptance race:** a loss of more than 5 % in the median, with an interval that excludes 1, needs a decision of the operator. The
older test stays beside it: the whole interval must lie above a loss of 10 %, with more blocks once if it is too wide. For a p99 the limit stays at
25 %, because it varies too much between runs.

An idea that an earlier round dropped below 3 % may come back under this rule. Hand in each candidate as one program, and the program that
all of them start from.

## The end

An acceptance race decides on each port under the limits for harm. Then the final race runs again, with the baselines, and with the workloads
that no thread has seen. The race of 30 December stays in the report as the state before this round.
