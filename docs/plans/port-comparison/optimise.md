# Optimisation rounds (U8)

Each language thread makes its own proxy faster and leaner. The exercise asks about languages, not
threads, so ideas are shared between rounds and each thread goes on until its gains run out. One
implementation for each language still cannot separate the two; the report speaks of these three proxies. The rules
are the same for all three threads. Round two has a first part of its own, without a race: see
[round-two.md](round-two.md). [Round six](round-six.md) was the last one for Go, Rust and Blood:
[results](results-round-six.md), [ideas](ideas-round-six.md). The last exchange of these three and both rounds of
Goose are finished too: [results](results-last-exchange.md). The four then ran [one race together](results-before-closing-round.md). One
[closing round](closing-round.md) for all four followed, with the shared ideas only: [results](results-closing-round.md).
After it, Blood looks for the [best design](blood-ceiling.md), under rules of its own.

## When a thread stops

- A thread stops after a round without a worthwhile gain, once it has answered every shared idea.
- The orchestrator decides that on new measurements, see "Accepting a round". The thread's own numbers
  choose ideas. They are never evidence of a gain, because somebody who tries 48 ideas finds some by luck.
- At least two rounds, because sharing starts in the second. At most six; then the operator decides.
- A stopped thread starts again when another thread publishes an idea that it has not answered.
- When Go, Rust and Blood have stopped, one last exchange lets them adopt shared ideas. It takes no new ones. It starts when Goose's first
  round is closed, and covers that round's ideas and those of round six.

The report shows gain against rounds, ideas and time for each language, and standings after round two,
when all three have had the same number of rounds.

## Accepting a round

- Before the measurement the thread names the headline metrics that the round should improve, with the
  direction. A gain on another metric is reported as unplanned and does not count for the stop rule.
- The round's binary runs beside the one before it, in 12 new paired blocks: all scenarios on one core,
  S1, S2 and S4 on two cores, and S1 and S2 with the LAN delay.
- **Gain** is tested once, on the first 12 blocks. A named metric must improve by at least 5 %
  (12.5 % for a p99). Its 95 % interval must exclude 1 and the exact signed-rank test must give
  p < 0.05 after Holm correction over the named metrics.
- **No harm** requires the whole interval for every metric, named or not, to lie above a loss of
  10 % (25 % for a p99). An interval that is too wide gets 12 more blocks once. Use all 24 blocks
  only to settle no harm. If the interval still reaches the limit, report the possible loss.
  The orchestrator asks the thread to explain or to take the change back.
- A metric with a missing pair in any of its planned blocks, including the extra 12, is not measured.
  It proves neither a gain nor the absence of harm. Still judge every metric with complete pairs.
  An unmeasured named metric stays in the Holm correction at p = 1.
- `lab conform` and `lab native` must give the verdict of the baseline or a better one for **every** id,
  P1 and P2 included. A new rule that the baseline also passes counts from the day it is announced.

## Sharing ideas

- Round one is private. It shows what each language and its tools lead to without help.
- After every round each thread hands in its list of ideas, failed ones included. The orchestrator
  publishes one list: the technique, what it changed and by how much, and the system features it needs.
  It holds no code and no link to another thread's work.
- Each thread answers every idea on the list with evidence: adopted, already had it, tried without a
  gain, or not practical in this language.
- An answer to a shared idea does not use up the round's allowance.
- For an adopted idea `LOG.md` records the gain, the time it took, the lines changed and any `unsafe` or
  C. The same idea in three languages is a direct comparison of them.
- Facts about the lab, Linux and the shared Kerberos library go to all threads at once.

## Budget

- Eight measured ideas per round. An idea counts once its paired run has started, kept or not.
  Unused ideas do not carry over.
- Reading, profiling and design are free, within the round.
- The same helpers as in the baseline units. Opus and Astra now run at high effort in all three threads
  and in their helpers; the baselines were written at medium. Astra reviews once per round, before the
  pull request. [round-two.md](round-two.md) says which model led which part.

## Rules

1. Profile first. Every idea names the metric it should move and the profile or count that suggests it.
2. One idea per commit. The commit body gives the before, the after and the interval.
3. This is a filter for ideas, not a proof. An idea stays when the target metric's 95 % interval excludes 1 in the right direction, the median
   gain is at least 3 %, and no other headline metric of the same run is worse by more than 3 % with an
   interval that excludes 1. For a p99 both limits are 12.5 %. Otherwise revert it and record it as tried.
   The headline metrics are the ones with paired comparisons in the report.
4. `lab conform` and `lab native` pass before the round's pull request. Changes of the contract get a new
   version and go to all three threads in the same words.
5. No weaker validation, no fewer log lines at the default level, and no detection of the lab.
6. `unsafe` and calls into libraries are allowed. `LOG.md` counts them after each round. Own C was allowed too until
   round five; now [it needs an exception](#own-code-in-the-own-language).
7. Defaults of the command line stay as they are.
8. The final race also uses workloads that nobody in the threads has seen. A gain that vanishes there is
   reported as tuned to the benchmark.

A thread does not read the other threads' branches, pull requests or logs.

## Own code in the own language

All code that we write for a proxy is in the language of that port. That includes the calls to libraries and to the
kernel, and the layout of their data.

- **Libraries of others may be in any language.** MIT Kerberos, OpenSSL and aws-lc stay as they are.
- **Tests, build scripts and profiling tools are free.** They are no part of the program that races.
- **An exception needs a decision of the operator,** case by case. The thread shows with a small program that the
  language cannot do it. An exception holds no protocol logic, and the report gives its lines and its reason.

| Port | State on 30 December 2026 |
|---|---|
| Go | No C on Linux. The macOS program has a small C file for Apple's Kerberos, and it does not race. |
| Rust | No C. It declares the functions and structures of MIT Kerberos in Rust. |
| Blood | No C since round six. It had 791 lines, with KDC exchange, DNS lookup and token building. |
| Goose | No C. It binds the functions of the system and of the libraries by name. |

## Sharing one machine

A build beside somebody's measurement spoils it, and the lab then repeats the block. So everything that
uses more than one core for more than a few seconds runs under the lab's lock:

    flock /tmp/spnego-proxy-lab.lock <build, test or profile command>

`lab bench` and `lab conform` take the lock themselves, so they need no `flock` around them. A script that
holds the lock may still call them: they see that their caller holds it and do not wait.
Hold the lock for one command at a time and never while thinking. Wait for the lock; do not work around it.

## Measuring an idea

From round two on, the orchestrator runs these races in batches: see part B of
[round-two.md](round-two.md). The text below still says how a race works.

Build the binary before and after the change, then race the two:

    lab bench -c <language> -bins old=/path/a,new=/path/b -blocks 6 \
        -scenarios S1,S1max,S2,S4,S5 -rate-s1 RATE1 -rate-s2 RATE2

- The rates freeze the offered load. The brief gives them.
- Add S3 for large bodies, S6 for slow readers, S7 for overload, S8 for start-up, `-budget 2` for a
  second core and `-rtt 500us` for a network. An idea that aims at one of these must run it.
- The report has the interval of every metric. With 6 blocks the smallest possible p-value is 0.03 before
  correction, so rule 3 uses the interval.
- S8 on the laptop: `bind()` costs about 5 ms there and 0.01 ms on Bravo. A gain that comes only from fewer
  binds is judged on Bravo.
- Rows count `tcp_timeouts` and `listen_overflows`. Neither should appear in a healthy run except the
  timeouts of S6.

## At the end of a round

One pull request into `lab/port-comparison` with a table of all ideas, kept and rejected: technique,
metric, before, after, interval, and what it needs from the system. The orchestrator runs the gate,
merges, measures, and publishes the standings and the shared list.
